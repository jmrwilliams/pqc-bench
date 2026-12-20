"""L1 crypto layer: protocol-independent cryptographic primitives.

Provides the TLS 1.3 key schedule (HKDF-SHA256), X25519 key exchange,
hybrid shared secret computation, AES-128-GCM AEAD, and transcript
hashing.  Designed so SSH / IKEv2 engines can reuse later.
"""

from __future__ import annotations

import hashlib
import hmac
import struct

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric.x25519 import (
    X25519PrivateKey,
    X25519PublicKey,
)
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDFExpand
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat


# ---------------------------------------------------------------------------
# HKDF-SHA256 (RFC 5869) with TLS 1.3 labelling (RFC 8446 §7.1)
# ---------------------------------------------------------------------------

def hkdf_extract(salt: bytes, ikm: bytes) -> bytes:
    """HKDF-Extract with SHA-256."""
    if not salt:
        salt = b'\x00' * 32
    return hmac.new(salt, ikm, hashlib.sha256).digest()


def hkdf_expand_label(
    secret: bytes, label: str, context: bytes, length: int,
) -> bytes:
    """HKDF-Expand-Label as defined in RFC 8446 §7.1."""
    tls_label = b'tls13 ' + label.encode()
    hkdf_label = (
        struct.pack('>H', length)
        + bytes([len(tls_label)]) + tls_label
        + bytes([len(context)]) + context
    )
    return HKDFExpand(
        algorithm=hashes.SHA256(),
        length=length,
        info=hkdf_label,
    ).derive(secret)


def derive_secret(
    secret: bytes, label: str, transcript_hash: bytes,
) -> bytes:
    """Derive-Secret as defined in RFC 8446 §7.1."""
    return hkdf_expand_label(secret, label, transcript_hash, 32)


def derive_handshake_secrets(
    shared_secret: bytes, transcript_hash_ch_sh: bytes,
) -> tuple[bytes, bytes, bytes]:
    """Derive handshake secrets from the shared secret and CH..SH transcript.

    Returns (handshake_secret, client_hs_traffic_secret, server_hs_traffic_secret).
    """
    early_secret = hkdf_extract(b'\x00' * 32, b'\x00' * 32)
    derived = derive_secret(early_secret, 'derived', hashlib.sha256(b'').digest())
    hs_secret = hkdf_extract(derived, shared_secret)
    c_hs = derive_secret(hs_secret, 'c hs traffic', transcript_hash_ch_sh)
    s_hs = derive_secret(hs_secret, 's hs traffic', transcript_hash_ch_sh)
    return hs_secret, c_hs, s_hs


def derive_master_and_app_secrets(
    hs_secret: bytes, transcript_hash_ch_sf: bytes,
) -> tuple[bytes, bytes, bytes]:
    """Derive master secret and application traffic secrets.

    Returns (master_secret, client_app_traffic_secret, server_app_traffic_secret).
    """
    derived = derive_secret(hs_secret, 'derived', hashlib.sha256(b'').digest())
    ms = hkdf_extract(derived, b'\x00' * 32)
    c_ap = derive_secret(ms, 'c ap traffic', transcript_hash_ch_sf)
    s_ap = derive_secret(ms, 's ap traffic', transcript_hash_ch_sf)
    return ms, c_ap, s_ap


def derive_traffic_keys(secret: bytes) -> tuple[bytes, bytes]:
    """Derive AES-128-GCM traffic key (16 bytes) and IV (12 bytes)."""
    key = hkdf_expand_label(secret, 'key', b'', 16)
    iv = hkdf_expand_label(secret, 'iv', b'', 12)
    return key, iv


def derive_finished_key(base_key: bytes) -> bytes:
    """Derive the Finished MAC key from a handshake traffic secret."""
    return hkdf_expand_label(base_key, 'finished', b'', 32)


def compute_finished_verify(
    finished_key: bytes, transcript_hash: bytes,
) -> bytes:
    """Compute the Finished verify_data HMAC."""
    return hmac.new(finished_key, transcript_hash, hashlib.sha256).digest()


# ---------------------------------------------------------------------------
# AES-128-GCM
# ---------------------------------------------------------------------------

def build_nonce(iv: bytes, seq: int) -> bytes:
    """XOR a 12-byte IV with a 64-bit sequence number (RFC 8446 §5.3)."""
    seq_bytes = seq.to_bytes(12, 'big')
    return bytes(a ^ b for a, b in zip(iv, seq_bytes))


def aes_gcm_encrypt(
    key: bytes, nonce: bytes, plaintext: bytes, aad: bytes,
) -> bytes:
    """Encrypt with AES-128-GCM."""
    return AESGCM(key).encrypt(nonce, plaintext, aad)


def aes_gcm_decrypt(
    key: bytes, nonce: bytes, ciphertext: bytes, aad: bytes,
) -> bytes:
    """Decrypt with AES-128-GCM."""
    return AESGCM(key).decrypt(nonce, ciphertext, aad)


# ---------------------------------------------------------------------------
# X25519 key exchange
# ---------------------------------------------------------------------------

class X25519KeyPair:
    """X25519 Diffie-Hellman key pair."""

    def __init__(self, private_key: X25519PrivateKey) -> None:
        self._private_key = private_key

    @classmethod
    def generate(cls) -> X25519KeyPair:
        """Generate a fresh key pair."""
        return cls(X25519PrivateKey.generate())

    def public_bytes(self) -> bytes:
        """Return the 32-byte raw public key."""
        return self._private_key.public_key().public_bytes(
            Encoding.Raw, PublicFormat.Raw,
        )

    def exchange(self, peer_public_bytes: bytes) -> bytes:
        """Perform the X25519 key exchange and return the shared secret."""
        peer_key = X25519PublicKey.from_public_bytes(peer_public_bytes)
        return self._private_key.exchange(peer_key)


# ---------------------------------------------------------------------------
# Hybrid shared secret (RFC 10024 / X25519MLKEM768)
# ---------------------------------------------------------------------------

def compute_hybrid_shared_secret(
    mlkem_ss: bytes, ecdhe_ss: bytes, *, ecdhe_first: bool = False,
) -> bytes:
    """Concatenate the two component secrets per RFC 10024 section 4.3.

    X25519MLKEM768 puts the ML-KEM secret first (the default).
    SecP256r1MLKEM768 and SecP384r1MLKEM1024 put the ECDHE secret first
    (``ecdhe_first=True``).
    """
    return ecdhe_ss + mlkem_ss if ecdhe_first else mlkem_ss + ecdhe_ss


# ---------------------------------------------------------------------------
# Transcript hash
# ---------------------------------------------------------------------------

class TranscriptHash:
    """Running SHA-256 transcript hash for TLS 1.3."""

    def __init__(self) -> None:
        self._h = hashlib.sha256()

    def update(self, data: bytes) -> None:
        """Append handshake message bytes to the transcript."""
        self._h.update(data)

    def current_hash(self) -> bytes:
        """Return the current transcript hash without consuming state."""
        return self._h.copy().digest()

    def copy(self) -> TranscriptHash:
        """Return an independent copy of this transcript hash."""
        new = TranscriptHash.__new__(TranscriptHash)
        new._h = self._h.copy()
        return new
