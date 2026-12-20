"""TLS 1.3 handshake message construction and parsing."""

from __future__ import annotations

import struct
from enum import IntEnum


class HandshakeType(IntEnum):
    """TLS handshake message types."""
    CLIENT_HELLO = 1
    SERVER_HELLO = 2
    ENCRYPTED_EXTENSIONS = 8
    CERTIFICATE = 11
    CERTIFICATE_VERIFY = 15
    FINISHED = 20


def wrap_handshake(msg_type: int, payload: bytes) -> bytes:
    """Wrap a payload in a handshake header (type + 3-byte length)."""
    length_bytes = struct.pack('>I', len(payload))[1:]
    return bytes([msg_type]) + length_bytes + payload


def build_client_hello(
    random_bytes: bytes,
    session_id: bytes,
    cipher_suites: list[int],
    extensions_bytes: bytes,
) -> bytes:
    """Build a ClientHello handshake message."""
    body = struct.pack('>H', 0x0303)  # legacy_version
    body += random_bytes
    body += bytes([len(session_id)]) + session_id
    body += struct.pack('>H', 2 * len(cipher_suites))
    body += b''.join(struct.pack('>H', cs) for cs in cipher_suites)
    body += b'\x01\x00'  # compression_methods: 1 method, null
    body += struct.pack('>H', len(extensions_bytes)) + extensions_bytes
    return wrap_handshake(HandshakeType.CLIENT_HELLO, body)


def build_server_hello(
    random_bytes: bytes,
    session_id_echo: bytes,
    cipher_suite: int,
    extensions_bytes: bytes,
) -> bytes:
    """Build a ServerHello handshake message."""
    body = struct.pack('>H', 0x0303)
    body += random_bytes
    body += bytes([len(session_id_echo)]) + session_id_echo
    body += struct.pack('>H', cipher_suite)
    body += b'\x00'  # compression_method: null
    body += struct.pack('>H', len(extensions_bytes)) + extensions_bytes
    return wrap_handshake(HandshakeType.SERVER_HELLO, body)


def build_encrypted_extensions(extensions_bytes: bytes) -> bytes:
    """Build an EncryptedExtensions handshake message."""
    body = struct.pack('>H', len(extensions_bytes)) + extensions_bytes
    return wrap_handshake(HandshakeType.ENCRYPTED_EXTENSIONS, body)


def build_certificate(
    cert_chain_der: list[bytes], request_context: bytes = b'',
) -> bytes:
    """Build a Certificate handshake message."""
    entries = b''
    for cert_der in cert_chain_der:
        cert_len = struct.pack('>I', len(cert_der))[1:]
        entries += cert_len + cert_der + struct.pack('>H', 0)
    total_len = struct.pack('>I', len(entries))[1:]
    body = (bytes([len(request_context)]) + request_context
            + total_len + entries)
    return wrap_handshake(HandshakeType.CERTIFICATE, body)


def build_certificate_verify(
    sig_algorithm: int, signature: bytes,
) -> bytes:
    """Build a CertificateVerify handshake message."""
    body = (struct.pack('>H', sig_algorithm)
            + struct.pack('>H', len(signature)) + signature)
    return wrap_handshake(HandshakeType.CERTIFICATE_VERIFY, body)


def build_finished(verify_data: bytes) -> bytes:
    """Build a Finished handshake message."""
    return wrap_handshake(HandshakeType.FINISHED, verify_data)


# -------------------------------------------------------------------
# Parsers
# -------------------------------------------------------------------

def parse_handshake(data: bytes) -> tuple[HandshakeType, bytes, bytes]:
    """Parse one handshake message from the front of *data*.

    Returns (msg_type, payload, remaining_bytes).
    """
    if len(data) < 4:
        raise ValueError(f"Handshake too short: {len(data)} bytes")
    msg_type = HandshakeType(data[0])
    length = int.from_bytes(data[1:4], 'big')
    if len(data) < 4 + length:
        raise ValueError(
            f"Handshake payload incomplete: need {length}, "
            f"have {len(data) - 4}"
        )
    return msg_type, data[4:4 + length], data[4 + length:]


def parse_server_hello(payload: bytes) -> dict:
    """Parse a ServerHello payload into its components."""
    off = 0
    legacy_version = struct.unpack('>H', payload[off:off + 2])[0]; off += 2
    random = payload[off:off + 32]; off += 32
    sid_len = payload[off]; off += 1
    session_id = payload[off:off + sid_len]; off += sid_len
    cipher_suite = struct.unpack('>H', payload[off:off + 2])[0]; off += 2
    compression = payload[off]; off += 1
    ext_len = struct.unpack('>H', payload[off:off + 2])[0]; off += 2
    extensions_data = payload[off:off + ext_len]
    return {
        'legacy_version': legacy_version,
        'random': random,
        'session_id': session_id,
        'cipher_suite': cipher_suite,
        'compression': compression,
        'extensions_data': extensions_data,
    }


def parse_client_hello(payload: bytes) -> dict:
    """Parse a ClientHello payload into its components."""
    off = 0
    legacy_version = struct.unpack('>H', payload[off:off + 2])[0]; off += 2
    random = payload[off:off + 32]; off += 32
    sid_len = payload[off]; off += 1
    session_id = payload[off:off + sid_len]; off += sid_len
    cs_len = struct.unpack('>H', payload[off:off + 2])[0]; off += 2
    cipher_suites = [
        struct.unpack('>H', payload[off + i:off + i + 2])[0]
        for i in range(0, cs_len, 2)
    ]
    off += cs_len
    comp_len = payload[off]; off += 1
    compression_methods = payload[off:off + comp_len]; off += comp_len
    ext_len = struct.unpack('>H', payload[off:off + 2])[0]; off += 2
    extensions_data = payload[off:off + ext_len]
    return {
        'legacy_version': legacy_version,
        'random': random,
        'session_id': session_id,
        'cipher_suites': cipher_suites,
        'compression_methods': compression_methods,
        'extensions_data': extensions_data,
    }
