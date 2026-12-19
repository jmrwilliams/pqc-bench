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
def timing() -> None:
    """Run timing side-channel analysis (Layer 2)."""
    click.echo("Timing analysis not yet implemented (Layer 2).")
    raise SystemExit(1)


# ---- tls ------------------------------------------------------------------

@main.command()
def tls() -> None:
    """Run TLS 1.3 handshake benchmarks (Layer 3)."""
    click.echo("TLS benchmarks not yet implemented (Layer 3).")
    raise SystemExit(1)
