"""Click CLI for pqc-bench."""

from __future__ import annotations

import click

from pqc_bench import __version__


@click.group()
@click.version_option(version=__version__)
def main() -> None:
    """pqc-bench: educational PQC test harness and analysis toolkit."""


# ---- vectors subgroup -----------------------------------------------------

@main.group()
def vectors() -> None:
    """Manage test vector downloads."""


@vectors.command()
def download() -> None:
    """Download and verify all test vectors listed in the manifest."""
    from pqc_bench.vectors import download_all

    click.echo("Downloading test vectors...")
    results = download_all()

    ok = len(results["ok"])
    missing = len(results["missing_hash"])
    failed = len(results["failed"])

    click.echo(f"\n  {ok} verified, {missing} missing hash, {failed} failed")

    if results["missing_hash"]:
        click.echo("\nFiles without SHA-256 (run 'pqc-bench vectors update-hashes'):")
        for key in results["missing_hash"]:
            click.echo(f"  {key}")

    if results["failed"]:
        click.echo("\nFailed:")
        for msg in results["failed"]:
            click.echo(f"  {msg}")
        raise SystemExit(1)


@vectors.command("update-hashes")
def update_hashes() -> None:
    """Download all vectors and print their SHA-256 hashes.

    Use this to populate the manifest after adding new vector files.
    Copy the output into tests/vectors/manifest.toml.
    """
    from pqc_bench.vectors import compute_hashes

    click.echo("Computing hashes for all vector files...")
    hashes = compute_hashes()

    click.echo("\n# Paste these into [files.<source>] in manifest.toml:\n")
    current_source = None
    for key, h in sorted(hashes.items()):
        source, _, path = key.partition(":")
        if source != current_source:
            click.echo(f"\n[files.{source}]")
            current_source = source
        click.echo(f'"{path}" = "{h}"')


@vectors.command()
def verify() -> None:
    """Verify cached vectors against manifest hashes."""
    from pqc_bench.vectors import download_all

    click.echo("Verifying cached vectors...")
    results = download_all()

    if results["failed"]:
        for msg in results["failed"]:
            click.echo(f"  FAIL: {msg}")
        raise SystemExit(1)

    click.echo(f"  {len(results['ok'])} files verified OK")
    if results["missing_hash"]:
        click.echo(f"  {len(results['missing_hash'])} files have no hash in manifest")


# ---- kat ------------------------------------------------------------------

@main.command()
def kat() -> None:
    """Run KAT (Known Answer Test) validation against NIST vectors."""
    click.echo("KAT validation not yet implemented (Layer 1).")
    raise SystemExit(1)


# ---- timing ---------------------------------------------------------------

@main.command()
@click.option(
    "--suite", "-s",
    type=click.Choice(["openssl", "openssl-mlkem", "openssl-mldsa", "calibration", "all"],
                       case_sensitive=False),
    default="openssl",
    help="Which test suite to run.  'openssl' runs both ML-KEM and ML-DSA.",
)
@click.option(
    "--samples", "-n",
    type=int,
    default=10_000,
    show_default=True,
    help="Number of measurements per class.",
)
@click.option(
    "--html", "html_path",
    type=click.Path(),
    default=None,
    help="Write an HTML report to this file.",
)
@click.option(
    "--json", "json_path",
    type=click.Path(),
    default=None,
    help="Write a JSON report to this file.",
)
@click.option(
    "--list-tests", is_flag=True, default=False,
    help="List all available tests and exit.",
)
@click.option(
    "--custom", "custom_path",
    type=click.Path(exists=True),
    default=None,
    help="Run a custom test from a Python file. See --custom-template.",
)
@click.option(
    "--custom-template", is_flag=True, default=False,
    help="Print a template for a custom test file and exit.",
)
def timing(suite: str, samples: int, html_path: str | None,
           json_path: str | None, list_tests: bool,
           custom_path: str | None, custom_template: bool) -> None:
    """Test PQC libraries for timing side-channel leaks.

    Runs cryptographic operations thousands of times with two types of input
    and checks whether the timing differs.  If it does, the library leaks
    secret information through how long it takes.

    \b
    Examples:
      pqc-bench timing                           # test OpenSSL (default)
      pqc-bench timing --suite calibration       # run calibration checks
      pqc-bench timing --suite all --html r.html # test everything, HTML report
      pqc-bench timing --custom my_test.py       # test your own library
      pqc-bench timing --custom-template > t.py  # get a template to edit
      pqc-bench timing -n 50000 --json data.json # more samples, JSON output
    """
    from pqc_bench.timing.measure import TimingConfig
    from pqc_bench.timing.targets import SUITES
    from pqc_bench.timing.environment import capture as capture_env
    from pqc_bench.timing.report import to_html, to_json

    if custom_template:
        from pqc_bench.timing.custom import CUSTOM_TEST_TEMPLATE
        click.echo(CUSTOM_TEST_TEMPLATE)
        return

    if list_tests:
        for key, s in SUITES.items():
            click.echo(f"\n  {key}: {s['name']}")
            click.echo(f"    {s['description']}")
            for fn in s["tests"]:
                click.echo(f"      - {fn.__name__.replace('test_', '')}")
        click.echo(f"\n  custom: Your own library")
        click.echo(f"    pqc-bench timing --custom my_test.py")
        click.echo(f"    pqc-bench timing --custom-template > my_test.py  (get started)")
        click.echo()
        return

    config = TimingConfig(samples_per_class=samples)
    env = capture_env()

    results = []

    # Run custom test if provided
    if custom_path:
        from pqc_bench.timing.custom import load_custom_test, run_custom_test

        click.echo(f"\nLoading custom test: {custom_path}")
        test = load_custom_test(custom_path)
        mod = test["module"]
        click.echo(f"  Target: {mod.target_name}")
        click.echo(f"  Operation: {mod.operation_name}")
        click.echo(f"  Running {samples:,} measurements per class...\n")

        result = run_custom_test(test, config)
        results.append(result)

        click.echo(result.summary())
        click.echo(f"\n  Completed in {result.elapsed_seconds:.1f}s\n")

    else:
        # Run built-in suites
        if suite == "all":
            suite_keys = list(SUITES.keys())
        elif suite == "openssl":
            suite_keys = ["openssl-mlkem", "openssl-mldsa"]
        else:
            suite_keys = [suite]

        for suite_key in suite_keys:
            s = SUITES[suite_key]

            check = s.get("check")
            if check:
                err = check()
                if err:
                    click.echo(f"\nSkipping {s['name']}:\n  {err}\n")
                    continue

            click.echo(f"\n{'='*60}")
            click.echo(f"  {s['name']}")
            click.echo(f"  {s['description']}")
            click.echo(f"{'='*60}")

            for test_fn in s["tests"]:
                name = test_fn.__name__.replace("test_", "").replace("_", " ")
                click.echo(f"\n  Running: {name} ({samples:,} samples)...")

                result = test_fn(config)
                results.append(result)

                v = result.verdict
                t = result.test
                if v == "PASS":
                    icon = "\u2705"
                elif v == "WARN":
                    icon = "\u26a0\ufe0f"
                else:
                    icon = "\u274c"

                def fmt(ns):
                    if abs(ns) >= 1_000_000:
                        return f"{ns/1e6:.1f}ms"
                    elif abs(ns) >= 1_000:
                        return f"{ns/1e3:.1f}\u00b5s"
                    return f"{ns:.0f}ns"

                click.echo(
                    f"  {icon} {v:4s}  |t|={t.abs_t:6.1f}  "
                    f"diff={fmt(t.mean_diff_ns):>10s}  "
                    f"({fmt(t.mean_a)} vs {fmt(t.mean_b)})  "
                    f"[{result.elapsed_seconds:.1f}s]"
                )

    if not results:
        click.echo("No tests could be run.")
        raise SystemExit(1)

    # Summary
    n_pass = sum(1 for r in results if r.verdict == "PASS")
    n_warn = sum(1 for r in results if r.verdict == "WARN")
    n_fail = sum(1 for r in results if r.verdict == "FAIL")
    click.echo(f"\n{'='*60}")
    click.echo(f"  {len(results)} tests: {n_pass} passed, {n_warn} warnings, {n_fail} failed")
    click.echo(f"{'='*60}\n")

    # Reports
    if html_path:
        from pathlib import Path
        Path(html_path).write_text(to_html(results, env), encoding="utf-8")
        click.echo(f"HTML report: {html_path}")

    if json_path:
        from pathlib import Path
        Path(json_path).write_text(to_json(results, env), encoding="utf-8")
        click.echo(f"JSON report: {json_path}")


# ---- probe ----------------------------------------------------------------

@main.command()
@click.argument('target', required=False)
@click.option('--scope', type=click.Path(exists=True), default=None,
              help='Path to .pqc-bench-scope.yaml for non-loopback targets.')
@click.option('--html', 'html_path', type=click.Path(), default=None,
              help='Write an HTML report to this file.')
@click.option('--json', 'json_path', type=click.Path(), default=None,
              help='Write a CycloneDX JSON report to this file.')
@click.option('--timeout', type=float, default=10.0, show_default=True,
              help='Timeout in seconds for each connection to a live target.')
@click.option('--lab', is_flag=True, default=False,
              help='Run against in-process OpenSSL servers (no network).')
@click.option('--quiet', '-q', is_flag=True, default=False,
              help='One line per test; leave out what was sent and what the server did.')
def probe(target: str | None, scope: str | None, html_path: str | None,
          json_path: str | None, timeout: float, lab: bool, quiet: bool) -> None:
    """Probe a TLS server's post-quantum capabilities.

    Runs 8 tests covering group negotiation, HRR, split ClientHello,
    invalid ML-KEM keys, flight size, P-256 detection, and TLS 1.2 fallback.

    TARGET is host, host:port or [IPv6]:port (port 443 if omitted).
    Loopback targets need nothing else; any other host must be listed in
    a scope file passed with --scope.

    \b
    Examples:
      pqc-bench probe --lab                          # test against local OpenSSL
      pqc-bench probe 127.0.0.1:4433                 # a server on this machine
      pqc-bench probe example.com --scope scope.yaml # a server you're authorised to test
      pqc-bench probe --lab --json report.json       # CycloneDX JSON output
      pqc-bench probe --lab --html report.html       # self-contained HTML report
    """
    from pqc_bench.probe.runner import run_lab, run_probe
    from pqc_bench.probe.output import to_cyclonedx_json, to_html, format_terminal

    if lab:
        result = run_lab(timeout=timeout)
    else:
        if not target:
            raise click.UsageError('TARGET is required unless --lab is used.')
        from pqc_bench.engine.scope import ScopeError
        from pqc_bench.probe.runner import TargetUnreachable
        try:
            result = run_probe(target, scope_path=scope, timeout=timeout)
        except ScopeError as e:
            raise click.UsageError(f'{e} See "Authorization" in the README.')
        except ValueError as e:
            raise click.UsageError(str(e))
        except TargetUnreachable as e:
            raise click.ClickException(str(e))

    click.echo(format_terminal(result, quiet=quiet))

    if html_path:
        from pathlib import Path
        Path(html_path).write_text(to_html(result), encoding='utf-8')
        click.echo(f'HTML report: {html_path}')

    if json_path:
        from pathlib import Path
        Path(json_path).write_text(to_cyclonedx_json(result), encoding='utf-8')
        click.echo(f'CycloneDX JSON report: {json_path}')


# ---- tls ------------------------------------------------------------------

@main.command()
@click.option("--samples", "-n", type=int, default=500, show_default=True,
              help="Handshakes per configuration.")
@click.option("--html", "html_path", type=click.Path(), default=None,
              help="Write an HTML report.")
@click.option("--json", "json_path", type=click.Path(), default=None,
              help="Write a JSON report.")
def tls(samples: int, html_path: str | None, json_path: str | None) -> None:
    """Measure the cost of post-quantum cryptography in TLS 1.3 handshakes.

    Compares classical (X25519 + ECDSA), hybrid (X25519MLKEM768 + ECDSA),
    and fully post-quantum (X25519MLKEM768 + ML-DSA-65) configurations.

    Reports handshake latency, bytes on the wire, and whether the server's
    response exceeds the TCP initial congestion window.

    \b
    Examples:
      pqc-bench tls                           # quick benchmark (500 handshakes)
      pqc-bench tls -n 2000 --html report.html   # more samples, HTML report
      pqc-bench tls --json data.json          # machine-readable output
    """
    from pqc_bench.tls.benchmark import run_benchmark, format_terminal, format_summary
    from pqc_bench.tls.benchmark import to_html, to_json
    from pqc_bench.timing.environment import capture as capture_env

    env = capture_env()

    click.echo(f"\nRunning TLS 1.3 handshake benchmark ({samples} handshakes per config)...")
    click.echo("Generating certificates...")

    results = run_benchmark(samples=samples)

    click.echo(format_terminal(results))
    click.echo("")

    summary = format_summary(results)
    if summary:
        click.echo("Bottom line:")
        click.echo(f"  {summary}")
        click.echo("")

    env_dict = env.to_dict()

    if html_path:
        from pathlib import Path
        Path(html_path).write_text(to_html(results, env_dict), encoding="utf-8")
        click.echo(f"HTML report: {html_path}")

    if json_path:
        from pathlib import Path
        Path(json_path).write_text(to_json(results, env_dict), encoding="utf-8")
        click.echo(f"JSON report: {json_path}")


# ---- report ---------------------------------------------------------------

@main.command()
@click.option(
    "--html", "html_path",
    type=click.Path(),
    default=None,
    help="Write combined HTML report to this file.",
)
@click.option(
    "--json", "json_path",
    type=click.Path(),
    default=None,
    help="Write combined JSON report to this file.",
)
@click.option(
    "--timing-only", is_flag=True, default=False,
    help="Run only timing analysis.",
)
@click.option(
    "--tls-only", is_flag=True, default=False,
    help="Run only TLS benchmarks.",
)
@click.option(
    "--samples", "-n",
    type=int,
    default=5000,
    show_default=True,
    help="Sample count for benchmarks.",
)
@click.option(
    "--rtt",
    type=float,
    default=50.0,
    show_default=True,
    help="Your network round-trip time in ms. Affects scale projections.",
)
@click.option(
    "--connections",
    type=int,
    default=None,
    help="Your daily connection count. Replaces the default 10K/1M/100M presets.",
)
@click.option(
    "--peak-cps",
    type=int,
    default=None,
    help="Peak new connections per second. For capacity planning.",
)
@click.option(
    "--resumption-rate",
    type=float,
    default=0.0,
    help="TLS session resumption rate (0.0-1.0). Resumed sessions skip the full handshake. "
         "Typical: 0.5-0.8 for web, near 0 for API-to-API.",
)
@click.option(
    "--chain-depth",
    type=int,
    default=2,
    show_default=True,
    help="Certificates in the server's chain (leaf + intermediates). More certs = more bytes with PQC.",
)
@click.option(
    "--egress-cost",
    type=float,
    default=None,
    help="Egress cost in $/GB. AWS: ~0.09, GCP: ~0.08, on-prem: 0.",
)
@click.option(
    "--pqc-client-pct",
    type=float,
    default=100.0,
    show_default=True,
    help="Percentage of clients that support PQC (0-100). The rest fall back to classical.",
)
@click.option(
    "--sensitivity-years",
    type=int,
    default=None,
    help="How many years your data must stay confidential. Frames the 'harvest now, decrypt later' risk.",
)
@click.option(
    "--baseline",
    type=str,
    default=None,
    help="Which config to compare against, e.g. 'RSA-4096'. Default: ECDSA.",
)
@click.option(
    "--label",
    type=str,
    default=None,
    help="Label for the report header, e.g. 'Production API cluster'.",
)
def report(html_path: str | None, json_path: str | None,
           timing_only: bool, tls_only: bool, samples: int,
           rtt: float, connections: int | None, peak_cps: int | None,
           resumption_rate: float, chain_depth: int, egress_cost: float | None,
           pqc_client_pct: float, sensitivity_years: int | None,
           baseline: str | None, label: str | None) -> None:
    """Run timing analysis and TLS benchmarks, produce a unified report.

    Customize for your environment to get projections specific to your setup:

    \b
    Examples:
      pqc-bench report --html report.html
      pqc-bench report --connections 500000 --rtt 20 --egress-cost 0.09
      pqc-bench report --resumption-rate 0.7 --pqc-client-pct 60
      pqc-bench report --sensitivity-years 10 --label "Healthcare API"
    """
    if timing_only and tls_only:
        raise click.UsageError("Cannot use both --timing-only and --tls-only.")

    from pqc_bench.report import run_all, format_terminal_summary, to_html, to_json

    user_env = {
        "rtt_ms": rtt,
        "connections_per_day": connections,
        "peak_cps": peak_cps,
        "resumption_rate": resumption_rate,
        "chain_depth": chain_depth,
        "egress_cost_per_gb": egress_cost,
        "pqc_client_pct": pqc_client_pct,
        "sensitivity_years": sensitivity_years,
        "baseline": baseline,
        "label": label,
    }

    data = run_all(samples, timing_only=timing_only, tls_only=tls_only,
                   baseline_name=baseline)
    timing_results = data["timing_results"]
    tls_results = data["tls_results"]
    env = data["env"]

    summary = format_terminal_summary(timing_results, tls_results, user_env=user_env)
    if summary:
        click.echo(summary)

    if html_path:
        from pathlib import Path
        Path(html_path).write_text(
            to_html(timing_results, tls_results, env, user_env=user_env),
            encoding="utf-8",
        )
        click.echo(f"HTML report: {html_path}")

    if json_path:
        from pathlib import Path
        Path(json_path).write_text(
            to_json(timing_results, tls_results, env, user_env=user_env),
            encoding="utf-8",
        )
        click.echo(f"JSON report: {json_path}")


# ---- assure ---------------------------------------------------------------

from pqc_bench.assure.cli import assure as _assure_group  # noqa: E402

main.add_command(_assure_group, name="assure")
