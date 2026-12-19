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
    "--target", "-t",
    type=click.Choice(["pqcbench", "openssl", "leaky", "all"], case_sensitive=False),
    default="pqcbench",
    help="Which PQC library to test.",
)
@click.option(
    "--samples", "-n",
    type=int,
    default=10_000,
    show_default=True,
    help="Number of measurements per class.",
)
@click.option(
    "--json-output", "json_path",
    type=click.Path(),
    default=None,
    help="Write detailed results to a JSON file.",
)
def timing(target: str, samples: int, json_path: str | None) -> None:
    """Test a PQC library for timing leaks.

    Runs ML-KEM-768 Decaps thousands of times with two types of input
    (valid and tampered ciphertexts) and checks whether the timing differs.
    If it does, the library leaks secret information through timing.

    Examples:

      pqc-bench timing                     # test our Python implementation

      pqc-bench timing --target openssl    # test OpenSSL

      pqc-bench timing -n 50000 --json results.json
    """
    from pqc_bench.timing.measure import TimingConfig
    from pqc_bench.timing.targets import TARGETS

    config = TimingConfig(samples_per_class=samples)

    targets_to_run = list(TARGETS.keys()) if target == "all" else [target]

    results = []
    for tgt in targets_to_run:
        entry = TARGETS[tgt]

        # Check availability
        check = entry.get("check")
        if check:
            err = check()
            if err:
                click.echo(f"\nSkipping {entry['name']}:\n  {err}\n")
                continue

        click.echo(f"\nTesting {entry['name']}...")
        click.echo(f"Running {samples:,} measurements per class. This may take a moment.\n")

        result = entry["run"](config)
        results.append(result)

        click.echo(result.summary())
        click.echo(f"\n  Completed in {result.elapsed_seconds:.1f}s")
        click.echo(f"  Timer resolution: {result.timer_resolution_ns} ns")
        click.echo("")

    # JSON output
    if json_path and results:
        import json

        data = []
        for r in results:
            data.append({
                "target": r.target_name,
                "operation": r.operation,
                "class_a": r.class_a_name,
                "class_b": r.class_b_name,
                "samples_per_class": r.test.n_a,
                "mean_a_ns": r.test.mean_a,
                "mean_b_ns": r.test.mean_b,
                "mean_diff_ns": r.test.mean_diff_ns,
                "t_statistic": r.test.t_statistic,
                "abs_t": r.test.abs_t,
                "verdict": r.verdict,
                "elapsed_seconds": r.elapsed_seconds,
                "timer_resolution_ns": r.timer_resolution_ns,
            })

        with open(json_path, "w") as f:
            json.dump(data, f, indent=2)
        click.echo(f"Results written to {json_path}")

    if not results:
        click.echo("No targets could be tested.")
        raise SystemExit(1)


# ---- tls ------------------------------------------------------------------

@main.command()
def tls() -> None:
    """Run TLS 1.3 handshake benchmarks (Layer 3)."""
    click.echo("TLS benchmarks not yet implemented (Layer 3).")
    raise SystemExit(1)
