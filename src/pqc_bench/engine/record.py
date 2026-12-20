"""TLS 1.3 record layer: serialize, parse, encrypt, and decrypt records."""

from __future__ import annotations

import struct
from enum import IntEnum

from pqc_bench.engine.crypto import aes_gcm_decrypt, aes_gcm_encrypt, build_nonce


class ContentType(IntEnum):
    """TLS record content types."""
    CHANGE_CIPHER_SPEC = 20
    ALERT = 21
    HANDSHAKE = 22
    APPLICATION_DATA = 23


LEGACY_VERSION = 0x0303


def serialize_record(content_type: int, payload: bytes) -> bytes:
    """Serialize a TLS record: 5-byte header + payload."""
    return struct.pack('>BHH', content_type, LEGACY_VERSION, len(payload)) + payload


def parse_record(data: bytes) -> tuple[int, bytes, bytes]:
    """Parse one TLS record from the front of *data*.

    Returns (content_type, payload, remaining_bytes).
    """
    if len(data) < 5:
        raise ValueError(f"Record too short: {len(data)} bytes")
    ct, _ver, length = struct.unpack('>BHH', data[:5])
    if len(data) < 5 + length:
        raise ValueError(
            f"Record payload incomplete: need {length}, have {len(data) - 5}"
        )
    return ct, data[5:5 + length], data[5 + length:]


def encrypt_record(
    inner_type: int,
    plaintext: bytes,
    key: bytes,
    iv: bytes,
    seq_num: int,
) -> bytes:
    """Encrypt a handshake / application message into a TLS 1.3 record."""
    inner = plaintext + bytes([inner_type])
    nonce = build_nonce(iv, seq_num)
    aad = struct.pack(
        '>BHH', ContentType.APPLICATION_DATA, LEGACY_VERSION, len(inner) + 16,
    )
    ciphertext = aes_gcm_encrypt(key, nonce, inner, aad)
    return serialize_record(ContentType.APPLICATION_DATA, ciphertext)


def decrypt_record(
    ciphertext_payload: bytes,
    key: bytes,
    iv: bytes,
    seq_num: int,
) -> tuple[int, bytes]:
    """Decrypt a TLS 1.3 encrypted record payload.

    Returns (inner_content_type, plaintext).
    """
    nonce = build_nonce(iv, seq_num)
    aad = struct.pack(
        '>BHH', ContentType.APPLICATION_DATA, LEGACY_VERSION,
        len(ciphertext_payload),
    )
    decrypted = aes_gcm_decrypt(key, nonce, ciphertext_payload, aad)
    # TLS 1.3 inner plaintext: content || content_type(1) || zero_padding
    # Walk backwards past any zero padding to find the content type.
    i = len(decrypted) - 1
    while i >= 0 and decrypted[i] == 0:
        i -= 1
    if i < 0:
        raise ValueError("Decrypted record has no content type")
    return decrypted[i], decrypted[:i]
