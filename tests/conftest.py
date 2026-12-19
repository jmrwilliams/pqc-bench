"""Shared pytest fixtures for pqc-bench tests."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from pqc_bench.vectors import CACHE_DIR, MANIFEST_PATH, get_vector, read_vector


# ---------------------------------------------------------------------------
# Helpers for skipping when vectors are not cached
# ---------------------------------------------------------------------------

def _vector_cached(source: str, path: str) -> bool:
    return (CACHE_DIR / source / path).exists()


def require_vector(source: str, path: str):
    """Return a pytest.mark.skipif that skips when a vector is not cached."""
    return pytest.mark.skipif(
        not _vector_cached(source, path),
        reason=f"Vector {source}:{path} not cached. Run: pqc-bench vectors download",
    )


# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------

@pytest.fixture(scope="session")
def manifest():
    """Load the vector manifest once per session."""
    import tomllib

    with open(MANIFEST_PATH, "rb") as f:
        return tomllib.load(f)


@pytest.fixture(scope="session")
def vector_loader(manifest):
    """Return a callable(source, path) -> Path that gets a cached vector."""
    def _load(source: str, path: str) -> Path:
        return get_vector(source, path, manifest=manifest)
    return _load
