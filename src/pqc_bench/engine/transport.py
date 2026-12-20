"""Transport abstractions for the adversarial protocol engine.

Provides MemoryBIO (in-process) and TCP socket transports.
TCP transport enforces scope gating via ScopeConfig.
"""

from __future__ import annotations

import abc
import select
import socket
import ssl
import threading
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

    def poll(self, timeout: float) -> bytes:
        """Return whatever the peer sends within *timeout* seconds, or b''.

        Only transports over a real network need this (see
        :class:`SocketTransport`); in-process ones return b''.
        """
        return b''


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


class LoopbackPair:
    """Two engine endpoints wired together in one process (client <-> server).

    Each endpoint runs in its own thread.  ``recv()`` returns data only once
    the peer has gone quiet (it is itself blocked in ``recv()`` or has
    finished), so a flight the peer wrote as several separate sends is
    delivered whole.  That mirrors how a real peer's flight arrives and
    keeps the single-read parsing in :class:`Handshake` deterministic.

    Use :meth:`run` to drive a client and a server to completion.
    """

    def __init__(self, timeout: float = 15.0) -> None:
        self._cond = threading.Condition()
        self._timeout = timeout
        self._buf = {'client': bytearray(), 'server': bytearray()}
        self._waiting = {'client': False, 'server': False}
        self._done = {'client': False, 'server': False}
        self.client = _LoopbackEnd(self, 'client', 'server')
        self.server = _LoopbackEnd(self, 'server', 'client')

    def run(self, make_client, make_server):
        """Run ``make_server(transport)`` in a thread and ``make_client`` here.

        Both arguments are callables taking a transport and returning a
        result (normally ``lambda t: Handshake(transport=t, ...).execute()``).
        Returns ``(client_result, server_result)``.
        """
        box: dict = {}

        def serve() -> None:
            try:
                box['server'] = make_server(self.server)
            finally:
                self.server.close()

        thread = threading.Thread(target=serve, daemon=True)
        thread.start()
        try:
            client_result = make_client(self.client)
        finally:
            self.client.close()
        thread.join(self._timeout)
        return client_result, box.get('server')


class _LoopbackEnd(Transport):
    """One endpoint of a :class:`LoopbackPair`."""

    def __init__(self, pair: LoopbackPair, me: str, peer: str) -> None:
        self._pair = pair
        self._me = me
        self._peer = peer

    def send(self, data: bytes) -> int:
        p = self._pair
        with p._cond:
            p._buf[self._peer] += data
            p._cond.notify_all()
        return len(data)

    def recv(self) -> bytes:
        p = self._pair
        with p._cond:
            p._waiting[self._me] = True
            p._cond.notify_all()
            try:
                p._cond.wait_for(
                    lambda: p._done[self._me] or (
                        len(p._buf[self._me]) > 0
                        and (p._waiting[self._peer] or p._done[self._peer])
                    ) or (
                        p._done[self._peer] and not p._buf[self._me]
                    ),
                    timeout=p._timeout,
                )
            finally:
                p._waiting[self._me] = False
            data = bytes(p._buf[self._me])
            p._buf[self._me].clear()
            return data

    def close(self) -> None:
        p = self._pair
        with p._cond:
            p._done[self._me] = True
            p._cond.notify_all()


class SocketTransport(Transport):
    """Transport over an already-connected socket, reading whole flights.

    A TLS peer usually writes its flight as several sends, and TCP may hand
    them to a single ``recv`` in pieces.  ``recv()`` therefore returns one
    complete TLS record at least, then keeps reading until the stream goes
    quiet for ``settle`` seconds, so :class:`Handshake` sees a whole flight.

    This class does **not** check scope.  Whoever creates the connection is
    responsible for that: :class:`TCPTransport` for outbound connections,
    the ``assure client --listen`` listener for inbound ones.
    """

    def __init__(self, sock: socket.socket, *, timeout: float = 10.0,
                 settle: float = 0.02) -> None:
        self._sock = sock
        self._timeout = timeout
        self._settle = settle
        sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)

    def send(self, data: bytes) -> int:
        self._sock.sendall(data)
        return len(data)

    def poll(self, timeout: float) -> bytes:
        try:
            ready, _, _ = select.select([self._sock], [], [], timeout)
        except (OSError, ValueError):
            return b''
        return self.recv() if ready else b''

    # Why the last recv() came back empty: 'timeout', 'reset' or 'closed'.
    last_end: str | None = None

    def recv(self) -> bytes:
        self._sock.settimeout(self._timeout)
        try:
            first = self._sock.recv(65536)
        except TimeoutError:
            self.last_end = 'timeout'
            return b''
        except ConnectionResetError:
            self.last_end = 'reset'
            return b''
        except OSError:
            self.last_end = 'reset'
            return b''
        if not first:
            self.last_end = 'closed'
            return b''
        buf = bytearray(first)
        # Make sure the first TLS record is complete (5-byte header + body).
        while len(buf) < 5 or len(buf) < 5 + int.from_bytes(buf[3:5], 'big'):
            try:
                more = self._sock.recv(65536)
            except OSError:
                break
            if not more:
                break
            buf += more
        # Then take whatever else the peer has already sent.
        self._sock.settimeout(self._settle)
        while True:
            try:
                more = self._sock.recv(65536)
            except OSError:
                break
            if not more:
                break
            buf += more
        return bytes(buf)

    def close(self) -> None:
        try:
            self._sock.close()
        except OSError:
            pass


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
