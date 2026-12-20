"""Transport abstractions for the adversarial protocol engine.

Provides MemoryBIO (in-process) and TCP socket transports.
TCP transport enforces scope gating via ScopeConfig.
"""

from __future__ import annotations

import abc
import socket
import ssl
from collections.abc import Callable

from pqc_bench.engine.scope import ScopeConfig, ScopeError


class Transport(abc.ABC):
    """Abstract byte-level transport."""

    @abc.abstractmethod
    def send(self, data: bytes) -> int: ...

    @abc.abstractmethod
    def recv(self) -> bytes: ...

    @abc.abstractmethod
    def close(self) -> None: ...

    def send_split(self, data: bytes, boundary: int) -> int:
        """Send *data* in two pieces, split at *boundary*."""
        n = self.send(data[:boundary])
        n += self.send(data[boundary:])
        return n


class MemoryBIOTransport(Transport):
    """In-process transport backed by ssl.MemoryBIO pairs.

    *peer_in*  — BIO we write to (feeding the peer).
    *peer_out* — BIO we read from (the peer's output).
    *pump_fn*  — drives the peer to process data.
    """

    def __init__(
        self,
        peer_in: ssl.MemoryBIO,
        peer_out: ssl.MemoryBIO,
        pump_fn: Callable[[], None],
    ) -> None:
        self._peer_in = peer_in
        self._peer_out = peer_out
        self._pump_fn = pump_fn

    def send(self, data: bytes) -> int:
        self._peer_in.write(data)
        return len(data)

    def recv(self) -> bytes:
        return self._peer_out.read() or b''

    def close(self) -> None:
        pass

    def pump(self) -> None:
        """Drive the peer to process pending data."""
        self._pump_fn()

    def send_split(self, data: bytes, boundary: int) -> int:
        self._peer_in.write(data[:boundary])
        self.pump()
        self._peer_in.write(data[boundary:])
        return len(data)

    def recv_all(self, max_rounds: int = 20) -> bytes:
        """Pump and read until data arrives or rounds exhausted."""
        for _ in range(max_rounds):
            self.pump()
            data = self._peer_out.read()
            if data:
                return data
        return b''


class TCPTransport(Transport):
    """TCP socket transport with scope-gated connection."""

    def __init__(self, scope: ScopeConfig) -> None:
        self._scope = scope
        self._sock: socket.socket | None = None

    def connect(self, host: str, port: int) -> None:
        if not self._scope.is_allowed(host, port):
            raise ScopeError(f"Target {host}:{port} not in scope")
        self._sock = socket.create_connection((host, port))

    def send(self, data: bytes) -> int:
        assert self._sock is not None, "Not connected"
        self._sock.sendall(data)
        return len(data)

    def recv(self) -> bytes:
        assert self._sock is not None, "Not connected"
        return self._sock.recv(16384)

    def close(self) -> None:
        if self._sock is not None:
            self._sock.close()
            self._sock = None

    def send_split(self, data: bytes, boundary: int) -> int:
        assert self._sock is not None, "Not connected"
        self._sock.setsockopt(
            socket.IPPROTO_TCP, socket.TCP_NODELAY, 1,
        )
        self._sock.sendall(data[:boundary])
        self._sock.sendall(data[boundary:])
        return len(data)
