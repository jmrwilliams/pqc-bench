"""Scope gating: controls which hosts the engine may contact.

A .pqc-bench-scope.yaml file lists allowed targets — exact hostnames,
IP addresses, and CIDR ranges.  Any target not in the list is denied.
"""

from __future__ import annotations

import ipaddress
from dataclasses import dataclass, field


class ScopeError(Exception):
    """Raised when a target host is not in the allowed scope."""


def is_loopback(host: str) -> bool:
    """True for localhost and loopback IP literals (no scope file needed)."""
    if host in ("localhost", "127.0.0.1", "::1"):
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


# MemoryBIO transport operates entirely in-process — no network I/O
# is performed, so scope gating is not required.
MEMORBIO_BYPASS = (
    "MemoryBIO transport does not perform network I/O and does not "
    "require a scope file.  Scope gating applies only to TCPTransport."
)


@dataclass
class ScopeConfig:
    """Allowed-target list loaded from a YAML scope file."""

    allow: list[str] = field(default_factory=list)

    @classmethod
    def from_file(cls, path: str) -> ScopeConfig:
        """Load a scope config from a YAML file.

        Expected format::

            version: 1
            allow:
              - localhost
              - 192.168.1.0/24
        """
        import yaml  # lazy — pyyaml is a test dependency

        with open(path) as f:
            data = yaml.safe_load(f)
        if data.get("version") != 1:
            raise ValueError(
                f"Unsupported scope file version: {data.get('version')}"
            )
        return cls(allow=data.get("allow", []))

    def is_allowed(self, host: str, port: int | None = None) -> bool:
        """Check whether *host* is permitted by the scope config.

        Matching rules (checked in order):
          (a) exact hostname string match,
          (b) exact IP address match,
          (c) CIDR network containment.
        """
        for entry in self.allow:
            # (a) exact hostname / string match
            if host == entry:
                return True

        # (b) and (c): IP / CIDR matching
        try:
            ip = ipaddress.ip_address(host)
        except ValueError:
            return False  # host is not an IP — only string match applies

        for entry in self.allow:
            # (b) exact IP match
            try:
                if ip == ipaddress.ip_address(entry):
                    return True
            except ValueError:
                pass
            # (c) CIDR containment
            try:
                if ip in ipaddress.ip_network(entry, strict=False):
                    return True
            except ValueError:
                pass

        return False
