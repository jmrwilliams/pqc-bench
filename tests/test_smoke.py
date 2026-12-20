"""Smoke tests: package imports, CLI help, manifest structure."""

from __future__ import annotations

import tomllib
from pathlib import Path

from click.testing import CliRunner

from pqc_bench.cli import main
from pqc_bench.vectors import MANIFEST_PATH


def test_package_imports():
    """Every sub-package should be importable."""
    import pqc_bench
    import pqc_bench.mlkem
    import pqc_bench.mldsa
    import pqc_bench.timing
    import pqc_bench.tls
    import pqc_bench.engine
    import pqc_bench.vectors

    assert pqc_bench.__version__


def test_cli_help():
    runner = CliRunner()
    result = runner.invoke(main, ["--help"])
    assert result.exit_code == 0
    assert "pqc-bench" in result.output


def test_cli_version():
    runner = CliRunner()
    result = runner.invoke(main, ["--version"])
    assert result.exit_code == 0
    assert "0.1.0" in result.output


def test_manifest_loads():
    """The manifest must parse and have the expected structure."""
    with open(MANIFEST_PATH, "rb") as f:
        m = tomllib.load(f)

    assert "sources" in m
    assert "files" in m

    for name, src in m["sources"].items():
        assert "repo" in src, f"source {name!r} missing 'repo'"
        assert "commit" in src, f"source {name!r} missing 'commit'"
        assert "license" in src, f"source {name!r} missing 'license'"
        assert len(src["commit"]) == 40, f"source {name!r} commit should be a full SHA"

    for source, files in m["files"].items():
        assert source in m["sources"], f"[files.{source}] has no matching [sources.{source}]"
        assert isinstance(files, dict), f"[files.{source}] should be a table"
