"""Test an external TLS client: we are the server, your client connects to us.

``ListeningClient`` plugs into :func:`pqc_bench.assure.sweep.run_client_sweep`
exactly like the in-process clients.  Each ``handshake()`` waits for one
inbound connection and runs our adversarial server on it.

Two safety properties matter more than anything else here:

* **A client that stops connecting is an error, never a PASS.**  If we gave
  up waiting and counted "no connection" as "ciphertext rejected", a client
  that crashed would look perfectly safe.  So running out of patience raises
  :class:`ClientStopped`.
* **Only authorised peers are served.**  A peer that is not on loopback must
  be in the scope file, or its connection is closed without a handshake.
"""

from __future__ import annotations

import socket
from collections.abc import Callable

from pqc_bench.assure.clients import GROUP_PARAMS
from pqc_bench.assure.layout import layout_for
from pqc_bench.engine.handshake import Handshake, HandshakeResult
from pqc_bench.engine.scope import ScopeConfig
from pqc_bench.engine.transport import SocketTransport
from pqc_bench.tls.certs import ecdsa_chain

_LOOPBACK = ("127.0.0.1", "::1", "localhost")


class ClientStopped(Exception):
    """The client under test stopped connecting before the sweep finished."""


def is_loopback(host: str) -> bool:
    import ipaddress
    if host in _LOOPBACK:
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


class ListeningClient:
    """A TLS client under test, reached by listening for its connections."""

    def __init__(
        self,
        host: str,
        port: int,
        group: str = "X25519MLKEM768",
        *,
        scope: ScopeConfig | None = None,
        connect_timeout: float = 120.0,
        on_status: Callable[[str], None] | None = None,
    ) -> None:
        if group not in GROUP_PARAMS:
            raise ValueError(f"group must be one of {sorted(GROUP_PARAMS)}")
        if not is_loopback(host) and scope is None:
            raise ValueError(
                "Listening on a non-loopback address needs a scope file "
                "(--scope) so only authorised peers are served."
            )
        self.group = group
        self.layout = layout_for(GROUP_PARAMS[group])
        self.chain = ecdsa_chain()
        self.scope = scope
        self.refused = 0
        self.connections = 0
        self._timeout = connect_timeout
        self._on_status = on_status
        self._srv = socket.create_server((host, port))
        self.host, self.port = self._srv.getsockname()[:2]
        self.name = f"external TLS client via {self.host}:{self.port} ({group})"

    # -- authorisation -----------------------------------------------------
    def peer_allowed(self, peer_ip: str) -> bool:
        if is_loopback(peer_ip):
            return True
        return self.scope is not None and self.scope.is_allowed(peer_ip)

    # -- ClientUnderTest interface ----------------------------------------
    def handshake(self, mutator: Callable[[bytes], bytes] | None) -> HandshakeResult:
        self._srv.settimeout(self._timeout)
        while True:
            try:
                conn, addr = self._srv.accept()
            except (TimeoutError, socket.timeout) as e:
                raise ClientStopped(
                    f"no connection from the client for {self._timeout:.0f}s "
                    f"after {self.connections} handshakes"
                ) from e
            if not self.peer_allowed(addr[0]):
                conn.close()
                self.refused += 1
                if self._on_status:
                    self._on_status(f"refused connection from {addr[0]} (not in scope)")
                continue
            break
        self.connections += 1
        transport = SocketTransport(conn)
        try:
            return Handshake(
                transport=transport, role="server", groups=[self.group],
                cert_chain=self.chain,
                mutators={"ciphertext": mutator} if mutator else None,
            ).execute()
        finally:
            transport.close()

    def close(self) -> None:
        self._srv.close()


def connections_needed(n_positions: int, trials: int = 1) -> int:
    """Fewest handshakes a sweep requests: control + positions x trials + control.

    Connections the client closes without answering are retried, so a sweep
    can need more.
    """
    return 2 + n_positions * max(1, trials)
