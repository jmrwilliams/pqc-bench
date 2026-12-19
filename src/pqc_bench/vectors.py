"""Test vector download, caching, and SHA-256 verification.

Reads tests/vectors/manifest.toml, downloads files from pinned GitHub commits
into .vectors_cache/, and verifies SHA-256 hashes before returning paths.
"""

from __future__ import annotations

import gzip
import hashlib
import tomllib
import urllib.request
import urllib.error
from pathlib import Path

# ---------------------------------------------------------------------------
# Paths
# ---------------------------------------------------------------------------

_PROJECT_ROOT = Path(__file__).resolve().parent.parent.parent
MANIFEST_PATH = _PROJECT_ROOT / "tests" / "vectors" / "manifest.toml"
CACHE_DIR = _PROJECT_ROOT / ".vectors_cache"


def _load_manifest() -> dict:
    with open(MANIFEST_PATH, "rb") as f:
        return tomllib.load(f)


# ---------------------------------------------------------------------------
# URL construction
# ---------------------------------------------------------------------------

def _raw_url(repo: str, commit: str, path: str) -> str:
    """Build a raw.githubusercontent.com URL for a file at a pinned commit."""
    return f"https://raw.githubusercontent.com/{repo}/{commit}/{path}"


# ---------------------------------------------------------------------------
# Download and hash
# ---------------------------------------------------------------------------

def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _download(url: str) -> bytes:
    """Download a URL and return the raw bytes."""
    req = urllib.request.Request(url, headers={"User-Agent": "pqc-bench/0.1"})
    with urllib.request.urlopen(req, timeout=120) as resp:
        return resp.read()


def manifest_sha256() -> str:
    """Return the SHA-256 of the manifest file itself, for CI cache keys."""
    return _sha256(MANIFEST_PATH.read_bytes())


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------

def get_vector(source: str, path: str, *, manifest: dict | None = None) -> Path:
    """Return the local path to a cached vector file, downloading if needed.

    Parameters
    ----------
    source : str
        Key in the manifest's [sources] table, e.g. "acvp", "cctv", "wycheproof".
    path : str
        Path within the source repo, e.g. "ML-KEM/intermediate/ML-KEM-768.txt".

    Returns
    -------
    Path
        Absolute path to the cached file.

    Raises
    ------
    ValueError
        If the file is not listed in the manifest or the hash doesn't match.
    """
    if manifest is None:
        manifest = _load_manifest()

    sources = manifest["sources"]
    if source not in sources:
        raise ValueError(f"Unknown source {source!r}; known: {list(sources)}")

    src = sources[source]
    repo = src["repo"]
    commit = src["commit"]

    # Look up expected hash
    files = manifest.get("files", {}).get(source, {})
    if path not in files:
        raise ValueError(
            f"File {path!r} not in manifest for source {source!r}. "
            f"Add it to [files.{source}] in {MANIFEST_PATH.name}."
        )
    expected_hash = files[source + ":" + path] if False else files[path]

    # Cache location mirrors the repo structure
    cached = CACHE_DIR / source / path
    if cached.exists():
        if expected_hash:
            actual = _sha256(cached.read_bytes())
            if actual != expected_hash:
                raise ValueError(
                    f"Hash mismatch for cached {source}:{path}\n"
                    f"  expected: {expected_hash}\n"
                    f"  actual:   {actual}"
                )
        return cached

    # Download
    url = _raw_url(repo, commit, path)
    print(f"  downloading {source}:{path} ...")
    try:
        data = _download(url)
    except urllib.error.HTTPError as exc:
        raise ValueError(f"Failed to download {url}: {exc}") from exc

    # Verify hash
    actual = _sha256(data)
    if expected_hash and actual != expected_hash:
        raise ValueError(
            f"Hash mismatch for downloaded {source}:{path}\n"
            f"  expected: {expected_hash}\n"
            f"  actual:   {actual}\n"
            f"  url:      {url}"
        )

    # Write to cache
    cached.parent.mkdir(parents=True, exist_ok=True)
    cached.write_bytes(data)
    return cached


def download_all(*, manifest: dict | None = None) -> dict[str, list[str]]:
    """Download and verify every file listed in the manifest.

    Returns a dict mapping status ("ok", "failed", "missing_hash") to lists
    of "source:path" strings.
    """
    if manifest is None:
        manifest = _load_manifest()

    results: dict[str, list[str]] = {"ok": [], "failed": [], "missing_hash": []}

    for source, files in manifest.get("files", {}).items():
        for path, expected_hash in files.items():
            key = f"{source}:{path}"
            try:
                get_vector(source, path, manifest=manifest)
                if not expected_hash:
                    results["missing_hash"].append(key)
                else:
                    results["ok"].append(key)
            except Exception as exc:
                results["failed"].append(f"{key} -- {exc}")

    return results


def compute_hashes(*, manifest: dict | None = None) -> dict[str, str]:
    """Download all files and return a dict of "source:path" -> sha256 hex.

    This is for populating the manifest with hashes after first download.
    """
    if manifest is None:
        manifest = _load_manifest()

    hashes: dict[str, str] = {}

    for source, files in manifest.get("files", {}).items():
        src = manifest["sources"][source]
        repo = src["repo"]
        commit = src["commit"]

        for path in files:
            cached = CACHE_DIR / source / path
            if not cached.exists():
                url = _raw_url(repo, commit, path)
                print(f"  downloading {source}:{path} ...")
                data = _download(url)
                cached.parent.mkdir(parents=True, exist_ok=True)
                cached.write_bytes(data)

            hashes[f"{source}:{path}"] = _sha256(cached.read_bytes())

    return hashes


def read_vector(source: str, path: str, **kwargs) -> str:
    """Get a vector file and return its text content.

    Transparently decompresses .gz files.
    """
    p = get_vector(source, path, **kwargs)
    if p.suffix == ".gz":
        return gzip.decompress(p.read_bytes()).decode()
    return p.read_text(encoding="utf-8")


def read_vector_bytes(source: str, path: str, **kwargs) -> bytes:
    """Get a vector file and return its raw bytes.

    Transparently decompresses .gz files.
    """
    p = get_vector(source, path, **kwargs)
    if p.suffix == ".gz":
        return gzip.decompress(p.read_bytes())
    return p.read_bytes()
