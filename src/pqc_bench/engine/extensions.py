"""TLS 1.3 extension types, constants, and builders."""

from __future__ import annotations

import struct

# Named groups (RFC 8446 §4.2.7, RFC 10024)
GROUP_X25519 = 0x001D
GROUP_X25519MLKEM768 = 0x11EC
GROUP_MLKEM768 = 0x0201

GROUP_NAMES: dict[int, str] = {
    GROUP_X25519: 'X25519',
    GROUP_X25519MLKEM768: 'X25519MLKEM768',
    GROUP_MLKEM768: 'MLKEM768',
}
GROUP_IDS: dict[str, int] = {v: k for k, v in GROUP_NAMES.items()}

# (client_share_size, server_share_size)
KEY_SHARE_SIZES: dict[str, tuple[int, int]] = {
    'X25519': (32, 32),
    'X25519MLKEM768': (1216, 1120),
    'MLKEM768': (1184, 1088),
}

# Signature algorithms (RFC 8446 §4.2.3)
SIG_ECDSA_SECP256R1_SHA256 = 0x0403
SIG_RSA_PSS_RSAE_SHA256 = 0x0804
SIG_MLDSA65 = 0x0905

SIG_ALGORITHM_NAMES: dict[int, str] = {
    SIG_ECDSA_SECP256R1_SHA256: 'ecdsa_secp256r1_sha256',
    SIG_RSA_PSS_RSAE_SHA256: 'rsa_pss_rsae_sha256',
    SIG_MLDSA65: 'mldsa65',
}

# Extension type codes (RFC 8446 §4.2)
EXT_SERVER_NAME = 0
EXT_SUPPORTED_GROUPS = 10
EXT_SIGNATURE_ALGORITHMS = 13
EXT_SUPPORTED_VERSIONS = 43
EXT_KEY_SHARE = 51


# ---------------------------------------------------------------------------
# Builders
# ---------------------------------------------------------------------------

def build_extension(ext_type: int, data: bytes) -> bytes:
    """Generic extension wrapper: type(2) + length(2) + data."""
    return struct.pack('>HH', ext_type, len(data)) + data


def build_supported_versions_ch() -> bytes:
    """ClientHello supported_versions: offer TLS 1.3 only."""
    return build_extension(EXT_SUPPORTED_VERSIONS, bytes([2, 0x03, 0x04]))


def build_supported_versions_sh() -> bytes:
    """ServerHello supported_versions: selected TLS 1.3."""
    return build_extension(EXT_SUPPORTED_VERSIONS, struct.pack('>H', 0x0304))


def build_supported_groups(group_ids: list[int]) -> bytes:
    """supported_groups extension."""
    body = struct.pack('>H', 2 * len(group_ids))
    body += b''.join(struct.pack('>H', g) for g in group_ids)
    return build_extension(EXT_SUPPORTED_GROUPS, body)


def build_key_share_ch(entries: list[tuple[int, bytes]]) -> bytes:
    """ClientHello key_share with one or more key shares."""
    shares = b''
    for group_id, key_data in entries:
        shares += struct.pack('>HH', group_id, len(key_data)) + key_data
    body = struct.pack('>H', len(shares)) + shares
    return build_extension(EXT_KEY_SHARE, body)


def build_key_share_sh(group_id: int, key_data: bytes) -> bytes:
    """ServerHello key_share with the selected share."""
    body = struct.pack('>HH', group_id, len(key_data)) + key_data
    return build_extension(EXT_KEY_SHARE, body)


def build_signature_algorithms(alg_ids: list[int]) -> bytes:
    """signature_algorithms extension."""
    body = struct.pack('>H', 2 * len(alg_ids))
    body += b''.join(struct.pack('>H', a) for a in alg_ids)
    return build_extension(EXT_SIGNATURE_ALGORITHMS, body)


def build_server_name(hostname: str) -> bytes:
    """server_name extension (SNI)."""
    name = hostname.encode()
    host_entry = bytes([0]) + struct.pack('>H', len(name)) + name
    list_data = struct.pack('>H', len(host_entry)) + host_entry
    return build_extension(EXT_SERVER_NAME, list_data)


# ---------------------------------------------------------------------------
# Parsers
# ---------------------------------------------------------------------------

def parse_extensions(data: bytes) -> dict[int, bytes]:
    """Parse a sequence of extensions into {type: data}."""
    result: dict[int, bytes] = {}
    offset = 0
    while offset + 4 <= len(data):
        ext_type, ext_len = struct.unpack('>HH', data[offset:offset + 4])
        offset += 4
        result[ext_type] = data[offset:offset + ext_len]
        offset += ext_len
    return result


def parse_key_share_sh(ext_data: bytes) -> tuple[int, bytes]:
    """Parse a ServerHello key_share: (group_id, key_bytes)."""
    group_id, length = struct.unpack('>HH', ext_data[:4])
    return group_id, ext_data[4:4 + length]


def parse_key_share_ch(ext_data: bytes) -> list[tuple[int, bytes]]:
    """Parse a ClientHello key_share: list of (group_id, key_bytes)."""
    total_len = struct.unpack('>H', ext_data[:2])[0]
    entries: list[tuple[int, bytes]] = []
    offset = 2
    end = 2 + total_len
    while offset + 4 <= end:
        group_id, length = struct.unpack('>HH', ext_data[offset:offset + 4])
        offset += 4
        entries.append((group_id, ext_data[offset:offset + length]))
        offset += length
    return entries
