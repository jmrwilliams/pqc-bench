"""TLS handshake benchmark: measure the cost of PQC in TLS 1.3.

Runs multiple handshakes for each configuration, collects statistics,
and reports the results with plain-language explanations.

The test matrix:
  Key exchange:  X25519 (classical), X25519MLKEM768 (hybrid)
  Certificates:  ECDSA P-256 (classical), ML-DSA-65 (post-quantum)

The classical configuration (X25519 + ECDSA) is the baseline.
Everything else is reported as a delta from the baseline.
"""

from __future__ import annotations

import json
import random
import statistics
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone

from pqc_bench.tls.certs import (
    CertChain, ecdsa_chain, mldsa65_chain,
    rsa2048_chain, rsa3072_chain, rsa4096_chain,
)
from pqc_bench.tls.handshake import HandshakeResult, do_handshake, _make_contexts


# TCP initial congestion window: 10 segments × 1448 bytes (RFC 6928)
INITIAL_CWND_BYTES = 14_480


@dataclass
class Config:
    """One TLS configuration to benchmark."""
    name: str
    group: str
    chain_fn: callable
    description: str


CONFIGS = [
    Config("X25519 + ECDSA",
           "X25519", ecdsa_chain,
           "Classical with ECDSA. What most public websites use today."),
    Config("X25519 + RSA-2048",
           "X25519", rsa2048_chain,
           "Classical with RSA-2048. Common minimum for enterprise."),
    Config("X25519 + RSA-3072",
           "X25519", rsa3072_chain,
           "Classical with RSA-3072. NIST 112-bit security equivalent."),
    Config("X25519 + RSA-4096",
           "X25519", rsa4096_chain,
           "Classical with RSA-4096. Used in high-security environments."),
    Config("X25519MLKEM768 + ECDSA",
           "X25519MLKEM768", ecdsa_chain,
           "Hybrid key exchange with classical certificates. "
           "What Chrome/Firefox negotiate today."),
    Config("MLKEM768 + ECDSA",
           "MLKEM768", ecdsa_chain,
           "PQ-only key exchange with classical certificates."),
    Config("X25519 + ML-DSA-65",
           "X25519", mldsa65_chain,
           "Classical key exchange with post-quantum certificates."),
    Config("X25519MLKEM768 + ML-DSA-65",
           "X25519MLKEM768", mldsa65_chain,
           "Fully post-quantum: hybrid key exchange + PQ certificates."),
    Config("MLKEM768 + ML-DSA-65",
           "MLKEM768", mldsa65_chain,
           "PQ-only everything: no classical cryptography at all."),
]


@dataclass
class ConfigResult:
    """Aggregated results for one configuration."""
    config: Config
    samples: int
    failures: int
    latency_ns: list[int] = field(default_factory=list)
    c2s_bytes: list[int] = field(default_factory=list)
    s2c_bytes: list[int] = field(default_factory=list)
    groups: list[str] = field(default_factory=list)
    sigalgs: list[str] = field(default_factory=list)

    @property
    def p50_ms(self) -> float:
        return statistics.median(self.latency_ns) / 1e6 if self.latency_ns else 0

    @property
    def p95_ms(self) -> float:
        if len(self.latency_ns) < 20:
            return self.p50_ms
        return self._percentile(95) / 1e6

    @property
    def p99_ms(self) -> float:
        if len(self.latency_ns) < 100:
            return self.p95_ms
        return self._percentile(99) / 1e6

    def _percentile(self, p: int) -> float:
        s = sorted(self.latency_ns)
        k = int(len(s) * p / 100)
        return s[min(k, len(s) - 1)]

    @property
    def median_c2s(self) -> int:
        return int(statistics.median(self.c2s_bytes)) if self.c2s_bytes else 0

    @property
    def median_s2c(self) -> int:
        return int(statistics.median(self.s2c_bytes)) if self.s2c_bytes else 0

    @property
    def median_total(self) -> int:
        return self.median_c2s + self.median_s2c

    @property
    def exceeds_cwnd(self) -> bool:
        """Does the server's first flight exceed the TCP initial congestion window?"""
        return self.median_s2c > INITIAL_CWND_BYTES


# ---------------------------------------------------------------------------
# Scale projections
# ---------------------------------------------------------------------------

@dataclass
class ScaleProjection:
    """What PQC costs at a given connection volume."""
    label: str
    connections_per_day: int
    baseline_name: str
    config_name: str
    extra_bytes_per_handshake: int
    extra_ms_per_handshake: float
    extra_bandwidth_mb_per_day: float
    extra_bandwidth_gb_per_month: float
    cwnd_extra_rtt: bool
    effective_latency_ms: float  # extra_ms + RTT if cwnd exceeded
    baseline_handshakes_per_sec: float
    config_handshakes_per_sec: float
    throughput_reduction_pct: float


SCALE_PRESETS = [
    ("Small service", 10_000),
    ("Medium service", 1_000_000),
    ("Large service", 100_000_000),
]


def compute_scale(
    results: list[ConfigResult],
    rtt_ms: float = 50.0,
) -> list[ScaleProjection]:
    """Compute scale projections for each config vs the baseline."""
    if not results:
        return []

    baseline = results[0]
    projections = []

    for label, conn_per_day in SCALE_PRESETS:
        for cr in results[1:]:
            extra_bytes = cr.median_total - baseline.median_total
            extra_ms = cr.p50_ms - baseline.p50_ms

            extra_bw_mb = (extra_bytes * conn_per_day) / (1024 * 1024)
            extra_bw_gb_month = (extra_bw_mb * 30) / 1024

            # If server response exceeds cwnd, add one RTT
            cwnd_hit = cr.exceeds_cwnd and not baseline.exceeds_cwnd
            effective_extra = extra_ms + (rtt_ms if cwnd_hit else 0)

            # Throughput: handshakes/sec based on CPU time
            baseline_hps = 1000 / baseline.p50_ms if baseline.p50_ms else 0
            config_hps = 1000 / cr.p50_ms if cr.p50_ms else 0
            reduction = ((baseline_hps - config_hps) / baseline_hps * 100) if baseline_hps else 0

            projections.append(ScaleProjection(
                label=label,
                connections_per_day=conn_per_day,
                baseline_name=baseline.config.name,
                config_name=cr.config.name,
                extra_bytes_per_handshake=extra_bytes,
                extra_ms_per_handshake=extra_ms,
                extra_bandwidth_mb_per_day=extra_bw_mb,
                extra_bandwidth_gb_per_month=extra_bw_gb_month,
                cwnd_extra_rtt=cwnd_hit,
                effective_latency_ms=effective_extra,
                baseline_handshakes_per_sec=baseline_hps,
                config_handshakes_per_sec=config_hps,
                throughput_reduction_pct=reduction,
            ))

    return projections


def run_benchmark(
    samples: int = 500,
    warmup: int = 10,
    configs: list[Config] | None = None,
) -> list[ConfigResult]:
    """Run the full benchmark across all configurations."""
    if configs is None:
        configs = CONFIGS

    results = []

    for cfg in configs:
        chain = cfg.chain_fn()
        contexts = _make_contexts(chain, cfg.group, num_tickets=0)

        cr = ConfigResult(config=cfg, samples=samples, failures=0)

        # Warm up
        for _ in range(warmup):
            do_handshake(chain, cfg.group, _contexts=contexts)

        # Measure
        for _ in range(samples):
            r = do_handshake(chain, cfg.group, _contexts=contexts)
            if r.success:
                cr.latency_ns.append(r.elapsed_ns)
                cr.c2s_bytes.append(r.client_to_server_bytes)
                cr.s2c_bytes.append(r.server_to_client_bytes)
                if r.group:
                    cr.groups.append(r.group)
                if r.server_sigalg:
                    cr.sigalgs.append(r.server_sigalg)
            else:
                cr.failures += 1

        results.append(cr)

    return results


def format_terminal(results: list[ConfigResult]) -> str:
    """Format results as terminal output with plain-language summary."""
    lines = []
    baseline = results[0] if results else None

    # Summary table
    lines.append("")
    lines.append(f"{'Configuration':35s} {'p50':>8s} {'p95':>8s} {'C→S':>7s} {'S→C':>7s} {'Total':>7s}")
    lines.append("-" * 78)

    for cr in results:
        c2s = f"{cr.median_c2s:,d}B"
        s2c = f"{cr.median_s2c:,d}B"
        total = f"{cr.median_total:,d}B"
        p50 = f"{cr.p50_ms:.1f}ms"
        p95 = f"{cr.p95_ms:.1f}ms"
        flag = " ⚠" if cr.exceeds_cwnd else ""
        lines.append(f"{cr.config.name:35s} {p50:>8s} {p95:>8s} {c2s:>7s} {s2c:>7s} {total:>7s}{flag}")

    # Deltas from baseline
    if baseline and len(results) > 1:
        lines.append("")
        lines.append("Compared to classical baseline:")
        for cr in results[1:]:
            dt = cr.p50_ms - baseline.p50_ms
            db = cr.median_total - baseline.median_total
            sign_t = "+" if dt >= 0 else ""
            sign_b = "+" if db >= 0 else ""
            pct = (dt / baseline.p50_ms * 100) if baseline.p50_ms else 0
            lines.append(
                f"  {cr.config.name:33s}  "
                f"{sign_t}{dt:.1f}ms ({sign_t}{pct:.0f}%)  "
                f"{sign_b}{db:,d} bytes"
            )

    # Callouts
    lines.append("")
    for cr in results:
        if cr.exceeds_cwnd:
            lines.append(
                f"⚠ {cr.config.name}: server sends {cr.median_s2c:,d} bytes, "
                f"which exceeds the TCP initial congestion window "
                f"({INITIAL_CWND_BYTES:,d} bytes). On a real network, this adds "
                f"at least one extra round trip before the handshake completes."
            )
        if cr.failures:
            lines.append(
                f"⚠ {cr.config.name}: {cr.failures}/{cr.samples} handshakes failed."
            )

    # Negotiated parameters
    lines.append("")
    for cr in results:
        grp = cr.groups[0] if cr.groups else "?"
        sig = cr.sigalgs[0] if cr.sigalgs else "?"
        lines.append(f"  {cr.config.name:33s}  group={grp}  sig={sig}")

    # Scale projections
    projections = compute_scale(results)
    if projections:
        # Show the most relevant configs at medium scale
        lines.append("")
        lines.append("At scale (assuming 50ms network round trip):")
        lines.append("")

        # Group by scale
        for scale_label, conn_per_day in SCALE_PRESETS:
            scale_projs = [p for p in projections if p.label == scale_label]
            # Pick the most interesting configs to show
            interesting = [p for p in scale_projs
                           if "MLKEM768" in p.config_name or "ML-DSA" in p.config_name]
            if not interesting:
                interesting = scale_projs[:2]

            lines.append(f"  {scale_label} ({conn_per_day:,d} connections/day):")
            for p in interesting:
                bw = (f"{p.extra_bandwidth_mb_per_day:.0f} MB/day"
                      if p.extra_bandwidth_mb_per_day < 1024
                      else f"{p.extra_bandwidth_mb_per_day/1024:.1f} GB/day")
                latency = f"+{p.effective_latency_ms:.1f}ms/conn"
                if p.cwnd_extra_rtt:
                    latency += " (incl. extra round trip)"
                throughput = f"{p.throughput_reduction_pct:.0f}% fewer handshakes/sec"
                short_name = p.config_name.replace("X25519MLKEM768", "hybrid").replace("MLKEM768", "PQ-only")
                lines.append(f"    {short_name:36s}  {bw:>14s}  {latency}")
            lines.append("")

    return "\n".join(lines)


def format_summary(results: list[ConfigResult]) -> str:
    """One-paragraph plain-language summary."""
    if not results or len(results) < 2:
        return ""

    baseline = results[0]
    hybrid = next((r for r in results if "X25519MLKEM" in r.config.group and "ECDSA" in r.config.name), None)
    pq_only_kex = next((r for r in results if r.config.group == "MLKEM768" and "ECDSA" in r.config.name), None)
    full_pq = next((r for r in results if "MLKEM" in r.config.group and "ML-DSA" in r.config.name), None)

    parts = []

    if hybrid:
        dt = hybrid.p50_ms - baseline.p50_ms
        db = hybrid.median_total - baseline.median_total
        pct = (dt / baseline.p50_ms * 100) if baseline.p50_ms else 0
        parts.append(
            f"Hybrid key exchange (X25519MLKEM768) adds {db:,d} bytes "
            f"to the handshake and takes {abs(pct):.0f}% "
            f"{'longer' if dt >= 0 else 'less time'} than classical."
        )

    if pq_only_kex and hybrid:
        dt_diff = pq_only_kex.p50_ms - hybrid.p50_ms
        db_diff = pq_only_kex.median_total - hybrid.median_total
        if abs(db_diff) < 100:
            parts.append(
                f"Dropping the classical X25519 from the key exchange "
                f"(PQ-only MLKEM768) saves almost nothing ({db_diff:+,d} bytes)."
            )
        else:
            parts.append(
                f"PQ-only key exchange (MLKEM768, no X25519) "
                f"{'saves' if db_diff < 0 else 'adds'} {abs(db_diff):,d} bytes "
                f"compared to hybrid."
            )

    if full_pq:
        dt = full_pq.p50_ms - baseline.p50_ms
        db = full_pq.median_total - baseline.median_total
        parts.append(
            f"Full post-quantum (hybrid key exchange + ML-DSA-65 certificates) "
            f"adds {db:,d} bytes and {dt:.1f}ms."
        )
        if full_pq.exceeds_cwnd:
            parts.append(
                f"The server's response ({full_pq.median_s2c:,d} bytes) exceeds "
                f"the TCP initial congestion window ({INITIAL_CWND_BYTES:,d} bytes), "
                f"which means it won't fit in a single network burst. On a real "
                f"network with latency, this adds an extra round trip to every "
                f"new connection."
            )

    return " ".join(parts)


def to_json(results: list[ConfigResult], env: dict) -> str:
    """Serialize to JSON."""
    data = {
        "tool": "pqc-bench tls",
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "environment": env,
        "initial_cwnd_bytes": INITIAL_CWND_BYTES,
        "summary": format_summary(results),
        "results": [],
    }
    for cr in results:
        data["results"].append({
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
    return json.dumps(data, indent=2)


def to_html(results: list[ConfigResult], env: dict) -> str:
    """Generate a self-contained HTML report."""
    now = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    summary = format_summary(results)
    baseline = results[0] if results else None

    # Build rows
    rows = ""
    for cr in results:
        cwnd_flag = ' class="warn"' if cr.exceeds_cwnd else ""
        delta = ""
        if baseline and cr is not baseline:
            dt = cr.p50_ms - baseline.p50_ms
            db = cr.median_total - baseline.median_total
            sign_t = "+" if dt >= 0 else ""
            sign_b = "+" if db >= 0 else ""
            delta = f"<br><small>{sign_t}{dt:.1f}ms / {sign_b}{db:,d}B</small>"
        rows += f"""<tr{cwnd_flag}>
          <td>{cr.config.name}{delta}</td>
          <td class="num">{cr.p50_ms:.1f}</td>
          <td class="num">{cr.p95_ms:.1f}</td>
          <td class="num">{cr.median_c2s:,d}</td>
          <td class="num">{cr.median_s2c:,d}</td>
          <td class="num">{cr.median_total:,d}</td>
        </tr>\n"""

    # Callouts
    callouts = ""
    for cr in results:
        if cr.exceeds_cwnd:
            callouts += (
                f'<div class="callout">\u26a0 <strong>{cr.config.name}</strong>: '
                f'The server sends {cr.median_s2c:,d} bytes, which exceeds the '
                f'TCP initial congestion window ({INITIAL_CWND_BYTES:,d} bytes). '
                f'On a real network, this adds at least one extra round trip '
                f'to every new connection.</div>'
            )

    # Scale projection rows for HTML
    scale_rows = ""
    projections = compute_scale(results)
    for scale_label, conn_per_day in SCALE_PRESETS:
        scale_projs = [p for p in projections if p.label == scale_label]
        interesting = [p for p in scale_projs
                       if "MLKEM768" in p.config_name or "ML-DSA" in p.config_name]
        if not interesting:
            interesting = scale_projs[:3]
        for p in interesting:
            bw = (f"{p.extra_bandwidth_mb_per_day:.0f} MB"
                  if p.extra_bandwidth_mb_per_day < 1024
                  else f"{p.extra_bandwidth_gb_per_month / 30 * 1024:.0f} MB")
            bw_mo = (f"{p.extra_bandwidth_gb_per_month:.1f} GB"
                     if p.extra_bandwidth_gb_per_month < 1024
                     else f"{p.extra_bandwidth_gb_per_month/1024:.1f} TB")
            latency = f"+{p.effective_latency_ms:.1f}ms"
            if p.cwnd_extra_rtt:
                latency += "*"
            short = p.config_name
            scale_rows += f"""<tr>
              <td>{scale_label}</td>
              <td>{conn_per_day:,d}</td>
              <td>{short}</td>
              <td class="num">{bw}/day</td>
              <td class="num">{bw_mo}/mo</td>
              <td class="num">{latency}</td>
              <td class="num">{p.throughput_reduction_pct:.0f}%</td>
            </tr>\n"""

    env_rows = "".join(f"<tr><td>{k}</td><td>{v}</td></tr>" for k, v in env.items())

    css = """
* { box-sizing: border-box; margin: 0; padding: 0; }
body { font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
       max-width: 950px; margin: 40px auto; padding: 0 20px; color: #1a1a1a; line-height: 1.6; }
h1 { font-size: 1.6rem; margin-bottom: 4px; }
.subtitle { color: #666; font-size: 0.9rem; margin-bottom: 24px; }
h2 { font-size: 1.2rem; margin: 28px 0 12px; border-bottom: 1px solid #e0e0e0; padding-bottom: 6px; }
.summary { background: #f8f9fa; border-radius: 8px; padding: 16px 20px; margin-bottom: 24px; }
table { width: 100%; border-collapse: collapse; margin: 10px 0; font-size: 0.9rem; }
th, td { text-align: left; padding: 8px 12px; border-bottom: 1px solid #eee; }
th { color: #666; font-weight: 500; background: #fafafa; }
td.num { text-align: right; font-variant-numeric: tabular-nums; }
tr.warn td { background: #fff8e1; }
small { color: #888; }
.callout { background: #fff3cd; border: 1px solid #ffc107; border-radius: 6px;
           padding: 12px 16px; margin: 12px 0; }
.env-table td:first-child { font-weight: 500; color: #666; width: 180px; }
details { margin: 20px 0; }
summary { cursor: pointer; color: #666; font-size: 0.9rem; }
.footer { margin-top: 40px; padding-top: 16px; border-top: 1px solid #e0e0e0;
          color: #999; font-size: 0.8rem; }
"""

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>pqc-bench TLS Benchmark</title>
<style>{css}</style>
</head>
<body>
  <h1>pqc-bench TLS Benchmark</h1>
  <div class="subtitle">{now} &mdash; {len(results)} configurations, {results[0].samples if results else 0} handshakes each</div>

  <h2>Summary</h2>
  <div class="summary"><p>{summary}</p></div>

  <h2>What is this?</h2>
  <p>This report measures the cost of post-quantum cryptography in TLS 1.3 handshakes.
  It compares classical cryptography (what the web uses today) with quantum-resistant
  alternatives, measuring how much longer the handshake takes and how much more data
  is sent.</p>
  <p>All handshakes run in-process on this machine (no network latency), so the
  times reflect pure CPU cost. The byte counts are exact TLS record sizes.</p>

  <h2>Results</h2>
  <table>
    <tr>
      <th>Configuration</th>
      <th>p50 (ms)</th><th>p95 (ms)</th>
      <th>Client→Server</th><th>Server→Client</th><th>Total</th>
    </tr>
    {rows}
  </table>

  {callouts}

  <h2>What the configurations mean</h2>
  <ul style="margin: 10px 0 10px 20px;">
    <li><strong>X25519 + RSA-2048</strong>: Classical with RSA certificates. Still
    common in enterprise environments. RSA-2048 certs are larger than ECDSA but
    much smaller than ML-DSA-65.</li>
    <li><strong>X25519 + ECDSA</strong>: The baseline. Classical key exchange and
    classical certificates. This is what most public websites use today.</li>
    <li><strong>X25519MLKEM768 + ECDSA</strong>: Hybrid key exchange (classical +
    quantum-resistant) with classical certificates. This is what Chrome, Firefox,
    and Cloudflare negotiate today. The key exchange is bigger, but certificates
    stay the same size.</li>
    <li><strong>MLKEM768 + ECDSA</strong>: PQ-only key exchange (no classical fallback)
    with classical certificates. Shows whether dropping X25519 saves anything.</li>
    <li><strong>X25519 + ML-DSA-65</strong>: Classical key exchange with post-quantum
    certificates. The certificates are much larger (~5x) because ML-DSA-65 public keys
    are 1,952 bytes and signatures are 3,309 bytes, compared to ~90 bytes for ECDSA.</li>
    <li><strong>X25519MLKEM768 + ML-DSA-65</strong>: Hybrid key exchange with PQ
    certificates. Both larger key exchange and larger certificates.</li>
    <li><strong>MLKEM768 + ML-DSA-65</strong>: Everything post-quantum, no classical
    cryptography at all. The end state if classical algorithms are fully deprecated.</li>
  </ul>

  <h2>Why the byte counts matter</h2>
  <p>When a server responds to a TLS handshake, TCP limits how many bytes it can send
  in the first burst (the "initial congestion window", typically {INITIAL_CWND_BYTES:,d} bytes
  per RFC 6928). If the server's response exceeds this, the remaining bytes have to wait
  for the client's acknowledgment before being sent. On a network with latency, this
  adds one full round trip to the handshake.</p>
  <p>With ECDSA certificates, the server's response easily fits. With ML-DSA-65 certificates,
  it doesn't — and that extra round trip can add 20-100ms depending on the connection.</p>

  <h2>Impact at scale</h2>
  <p>Per-handshake costs add up. The table below shows the additional bandwidth and
  latency for each PQC configuration at different connection volumes, assuming
  a 50ms network round trip. Configurations that exceed the TCP congestion window
  get an extra 50ms per connection (marked with *).</p>
  <table>
    <tr>
      <th>Scale</th><th>Conn/day</th><th>Configuration</th>
      <th>Extra BW</th><th>Extra BW/mo</th>
      <th>Latency</th><th>Throughput loss</th>
    </tr>
    {scale_rows}
  </table>
  <p><small>* Includes one extra network round trip (50ms) because the server's
  response exceeds the TCP initial congestion window. Throughput loss is CPU-only
  and assumes single-threaded handshake processing.</small></p>

  <details>
    <summary>Environment details</summary>
    <table class="env-table">{env_rows}</table>
  </details>

  <div class="footer">
    Generated by <a href="https://github.com/jmrwilliams/pqc-bench">pqc-bench</a>
  </div>
</body>
</html>"""
