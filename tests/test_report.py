"""Tests for the combined report command."""

from __future__ import annotations

import json

import pytest
from click.testing import CliRunner

from pqc_bench.cli import main


def test_report_cli_help():
    runner = CliRunner()
    result = runner.invoke(main, ["report", "--help"])
    assert result.exit_code == 0
    assert "timing" in result.output.lower()
    assert "tls" in result.output.lower()


def test_report_cli_runs(tmp_path):
    html_file = tmp_path / "report.html"
    json_file = tmp_path / "report.json"
    runner = CliRunner()
    result = runner.invoke(main, [
        "report", "--timing-only", "--samples", "200",
        "--html", str(html_file), "--json", str(json_file),
    ])
    assert result.exit_code == 0, result.output
    assert html_file.exists()
    html_content = html_file.read_text(encoding="utf-8")
    assert "pqc-bench Report" in html_content
    assert "Timing" in html_content
    assert json_file.exists()
    data = json.loads(json_file.read_text(encoding="utf-8"))
    assert "timing" in data


def test_report_tls_only(tmp_path):
    json_file = tmp_path / "report.json"
    runner = CliRunner()
    result = runner.invoke(main, [
        "report", "--tls-only", "--samples", "50",
        "--json", str(json_file),
    ])
    assert result.exit_code == 0, result.output
    data = json.loads(json_file.read_text(encoding="utf-8"))
    assert data["tls"] is not None
    assert len(data["tls"]["results"]) > 0
    assert data["timing"] is None


@pytest.mark.slow
def test_report_combined_html(tmp_path):
    html_file = tmp_path / "report.html"
    runner = CliRunner()
    result = runner.invoke(main, [
        "report", "--samples", "50",
        "--html", str(html_file),
    ])
    assert result.exit_code == 0, result.output
    html_content = html_file.read_text(encoding="utf-8")
    assert "Timing" in html_content
    assert "TLS" in html_content


def test_report_mutual_exclusion():
    runner = CliRunner()
    result = runner.invoke(main, ["report", "--timing-only", "--tls-only"])
    assert result.exit_code != 0
