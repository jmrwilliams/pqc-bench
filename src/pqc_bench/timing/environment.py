"""Capture the environment for reproducible timing reports."""

from __future__ import annotations

import os
import platform
import sys
import time
from dataclasses import dataclass


@dataclass
class Environment:
    os_name: str
    os_version: str
    cpu: str
    python_version: str
    openssl_version: str
    cryptography_version: str
    pqc_bench_version: str
    timer_name: str
    timer_resolution_ns: int
    machine: str
    hostname: str

    def to_dict(self) -> dict:
        return {
            "os": f"{self.os_name} {self.os_version}",
            "cpu": self.cpu,
            "machine": self.machine,
            "hostname": self.hostname,
            "python": self.python_version,
            "openssl": self.openssl_version,
            "cryptography": self.cryptography_version,
            "pqc_bench": self.pqc_bench_version,
            "timer": self.timer_name,
            "timer_resolution_ns": self.timer_resolution_ns,
        }


def capture() -> Environment:
    """Snapshot the current environment."""
    info = time.get_clock_info("perf_counter")

    openssl_ver = "unknown"
    crypto_ver = "not installed"
    try:
        import ssl
        openssl_ver = ssl.OPENSSL_VERSION
    except Exception:
        pass
    try:
        import cryptography
        crypto_ver = cryptography.__version__
        from cryptography.hazmat.backends.openssl.backend import backend
        openssl_ver = backend.openssl_version_text()
    except Exception:
        pass

    from pqc_bench import __version__

    cpu = platform.processor() or "unknown"
    if sys.platform == "win32":
        try:
            import winreg
            key = winreg.OpenKey(
                winreg.HKEY_LOCAL_MACHINE,
                r"HARDWARE\DESCRIPTION\System\CentralProcessor\0",
            )
            cpu = winreg.QueryValueEx(key, "ProcessorNameString")[0].strip()
            winreg.CloseKey(key)
        except Exception:
            pass

    return Environment(
        os_name=platform.system(),
        os_version=platform.version(),
        cpu=cpu,
        python_version=platform.python_version(),
        openssl_version=openssl_ver,
        cryptography_version=crypto_ver,
        pqc_bench_version=__version__,
        timer_name=info.implementation,
        timer_resolution_ns=int(info.resolution * 1e9),
        machine=platform.machine(),
        hostname=platform.node(),
    )
