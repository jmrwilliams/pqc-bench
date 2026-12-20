"""Connect this repo's TLS engine, as a client, to a server on loopback.

    uv run python interop/engine_client.py <port> <group> [<group> ...]

Prints one line per group and exits 1 if any handshake failed.  Loopback
only: the interop peers run in local containers with published ports.
"""

from __future__ import annotations

import socket
import sys

from pqc_bench.engine.handshake import Handshake
from pqc_bench.engine.transport import SocketTransport


def handshake(port: int, group: str):
    sock = socket.create_connection(("127.0.0.1", port), timeout=10)
    try:
        return Handshake(
            transport=SocketTransport(sock, timeout=10), role="client", groups=[group],
        ).execute()
    finally:
        sock.close()


def main() -> int:
    port = int(sys.argv[1])
    failed = 0
    for group in sys.argv[2:]:
        r = handshake(port, group)
        status = "ok" if r.success else f"FAILED: {r.error}"
        print(f"engine client -> :{port} {group:20s} {status} (negotiated {r.negotiated_group})")
        failed += not r.success
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
