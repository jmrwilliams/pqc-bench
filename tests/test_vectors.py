"""Tests for the vector download and verification infrastructure."""

from __future__ import annotations

import json
import tomllib

import pytest

from pqc_bench.vectors import (
    CACHE_DIR,
    MANIFEST_PATH,
    download_all,
    get_vector,
    read_vector,
)


@pytest.fixture(scope="module")
def manifest():
    with open(MANIFEST_PATH, "rb") as f:
        return tomllib.load(f)


# ---------------------------------------------------------------------------
# Hash verification
# ---------------------------------------------------------------------------

@pytest.mark.vectors
def test_all_hashes_present(manifest):
    """Every file in the manifest must have a non-empty SHA-256 hash."""
    missing = []
    for source, files in manifest.get("files", {}).items():
        for path, sha in files.items():
            if not sha:
                missing.append(f"{source}:{path}")
    assert not missing, f"Files without hashes: {missing}"


@pytest.mark.vectors
def test_download_and_verify(manifest):
    """download_all should report zero failures."""
    results = download_all(manifest=manifest)
    assert not results["failed"], f"Failed downloads: {results['failed']}"
    assert not results["missing_hash"], f"Missing hashes: {results['missing_hash']}"
    assert len(results["ok"]) == sum(
        len(f) for f in manifest["files"].values()
    )


# ---------------------------------------------------------------------------
# Spot-check that key files are valid and readable
# ---------------------------------------------------------------------------

@pytest.mark.vectors
def test_acvp_mlkem_keygen_prompt_is_valid_json(manifest):
    """The ACVP ML-KEM KeyGen prompt should be parseable JSON."""
    p = get_vector(
        "acvp",
        "gen-val/json-files/ML-KEM-keyGen-FIPS203/prompt.json",
        manifest=manifest,
    )
    data = json.loads(p.read_text(encoding="utf-8"))
    # ACVP prompts have a testGroups array
    assert "testGroups" in data, f"Expected testGroups key, got: {list(data.keys())}"


@pytest.mark.vectors
def test_cctv_intermediate_768_has_values(manifest):
    """The CCTV ML-KEM-768 intermediate file should contain known labels."""
    text = read_vector(
        "cctv", "ML-KEM/intermediate/ML-KEM-768.txt", manifest=manifest
    )
    # The file lists intermediate values with labels like "d =" and "ek ="
    assert "d =" in text
    assert "ek =" in text


@pytest.mark.vectors
def test_wycheproof_mlkem768_has_test_groups(manifest):
    """The Wycheproof ML-KEM-768 file should have testGroups with tests."""
    p = get_vector(
        "wycheproof",
        "testvectors_v1/mlkem_768_test.json",
        manifest=manifest,
    )
    data = json.loads(p.read_text(encoding="utf-8"))
    assert "testGroups" in data
    # At least one test group with at least one test
    assert len(data["testGroups"]) > 0
    assert len(data["testGroups"][0]["tests"]) > 0


@pytest.mark.vectors
def test_get_vector_rejects_unknown_source():
    with pytest.raises(ValueError, match="Unknown source"):
        get_vector("nonexistent", "foo.json")


@pytest.mark.vectors
def test_get_vector_rejects_unlisted_file():
    with pytest.raises(ValueError, match="not in manifest"):
        get_vector("acvp", "not/a/real/file.json")
