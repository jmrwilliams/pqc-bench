"""Generate test certificate chains for TLS benchmarking.

Creates self-signed CA → leaf chains for each signature algorithm.
The certificates are generated once per run and cached in memory.

Supported signature algorithms:
  - ECDSA P-256 (classical, what most of the web uses today)
  - ML-DSA-65 (post-quantum, FIPS 204, ~3x larger signatures)
"""

from __future__ import annotations

import datetime
from dataclasses import dataclass
from functools import lru_cache

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID


@dataclass
class CertChain:
    """A CA + leaf certificate chain with private keys."""
    ca_cert_pem: bytes
    ca_key_pem: bytes
    leaf_cert_pem: bytes
    leaf_key_pem: bytes
    sig_algorithm: str

    @property
    def chain_pem(self) -> bytes:
        """Leaf + CA certs concatenated, as a server would send them."""
        return self.leaf_cert_pem + self.ca_cert_pem


def _make_name(cn: str) -> x509.Name:
    return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])


def _validity() -> tuple[datetime.datetime, datetime.datetime]:
    now = datetime.datetime.now(datetime.timezone.utc)
    return now, now + datetime.timedelta(days=365)


# Strict verifiers (Python 3.13+'s default context sets VERIFY_X509_STRICT,
# for example) reject certificates without key identifiers and key usage,
# so the test chain carries the extensions a public CA would issue.

def _ca_extensions(builder: x509.CertificateBuilder, ca_pub) -> x509.CertificateBuilder:
    ski = x509.SubjectKeyIdentifier.from_public_key(ca_pub)
    return (
        builder
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=False, content_commitment=False,
                key_encipherment=False, data_encipherment=False,
                key_agreement=False, key_cert_sign=True, crl_sign=True,
                encipher_only=False, decipher_only=False,
            ),
            critical=True,
        )
        .add_extension(ski, critical=False)
        .add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_subject_key_identifier(ski),
            critical=False,
        )
    )


def _leaf_extensions(builder: x509.CertificateBuilder, leaf_pub, ca_pub) -> x509.CertificateBuilder:
    return (
        builder
        .add_extension(
            x509.SubjectAlternativeName([x509.DNSName("localhost")]),
            critical=False,
        )
        .add_extension(
            x509.KeyUsage(
                digital_signature=True, content_commitment=False,
                key_encipherment=False, data_encipherment=False,
                key_agreement=False, key_cert_sign=False, crl_sign=False,
                encipher_only=False, decipher_only=False,
            ),
            critical=True,
        )
        .add_extension(
            x509.ExtendedKeyUsage([x509.oid.ExtendedKeyUsageOID.SERVER_AUTH]),
            critical=False,
        )
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(leaf_pub), critical=False)
        .add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_pub),
            critical=False,
        )
    )


@lru_cache(maxsize=8)
def rsa_chain(key_size: int = 2048) -> CertChain:
    """Generate an RSA CA + leaf chain at the given key size."""
    from cryptography.hazmat.primitives.asymmetric import rsa

    not_before, not_after = _validity()
    name = f"RSA-{key_size}"

    ca_key = rsa.generate_private_key(public_exponent=65537, key_size=key_size)
    ca_cert = _ca_extensions(
        x509.CertificateBuilder()
        .subject_name(_make_name(f"pqc-bench {name} CA"))
        .issuer_name(_make_name(f"pqc-bench {name} CA"))
        .public_key(ca_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(not_before)
        .not_valid_after(not_after),
        ca_key.public_key(),
    ).sign(ca_key, hashes.SHA256())

    leaf_key = rsa.generate_private_key(public_exponent=65537, key_size=key_size)
    leaf_cert = _leaf_extensions(
        x509.CertificateBuilder()
        .subject_name(_make_name(f"pqc-bench {name} leaf"))
        .issuer_name(ca_cert.subject)
        .public_key(leaf_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(not_before)
        .not_valid_after(not_after),
        leaf_key.public_key(), ca_key.public_key(),
    ).sign(ca_key, hashes.SHA256())

    return CertChain(
        ca_cert_pem=ca_cert.public_bytes(serialization.Encoding.PEM),
        ca_key_pem=ca_key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.TraditionalOpenSSL,
            serialization.NoEncryption(),
        ),
        leaf_cert_pem=leaf_cert.public_bytes(serialization.Encoding.PEM),
        leaf_key_pem=leaf_key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.TraditionalOpenSSL,
            serialization.NoEncryption(),
        ),
        sig_algorithm=name,
    )


def rsa2048_chain() -> CertChain:
    return rsa_chain(2048)

def rsa3072_chain() -> CertChain:
    return rsa_chain(3072)

def rsa4096_chain() -> CertChain:
    return rsa_chain(4096)


@lru_cache(maxsize=4)
def ecdsa_chain() -> CertChain:
    """Generate an ECDSA P-256 CA + leaf chain."""
    not_before, not_after = _validity()

    # CA key and self-signed cert
    ca_key = ec.generate_private_key(ec.SECP256R1())
    ca_cert = _ca_extensions(
        x509.CertificateBuilder()
        .subject_name(_make_name("pqc-bench ECDSA CA"))
        .issuer_name(_make_name("pqc-bench ECDSA CA"))
        .public_key(ca_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(not_before)
        .not_valid_after(not_after),
        ca_key.public_key(),
    ).sign(ca_key, hashes.SHA256())

    # Leaf key and cert signed by CA
    leaf_key = ec.generate_private_key(ec.SECP256R1())
    leaf_cert = _leaf_extensions(
        x509.CertificateBuilder()
        .subject_name(_make_name("pqc-bench ECDSA leaf"))
        .issuer_name(ca_cert.subject)
        .public_key(leaf_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(not_before)
        .not_valid_after(not_after),
        leaf_key.public_key(), ca_key.public_key(),
    ).sign(ca_key, hashes.SHA256())

    return CertChain(
        ca_cert_pem=ca_cert.public_bytes(serialization.Encoding.PEM),
        ca_key_pem=ca_key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.TraditionalOpenSSL,
            serialization.NoEncryption(),
        ),
        leaf_cert_pem=leaf_cert.public_bytes(serialization.Encoding.PEM),
        leaf_key_pem=leaf_key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.TraditionalOpenSSL,
            serialization.NoEncryption(),
        ),
        sig_algorithm="ECDSA P-256",
    )


@lru_cache(maxsize=4)
def mldsa65_chain() -> CertChain:
    """Generate an ML-DSA-65 CA + leaf chain."""
    from cryptography.hazmat.primitives.asymmetric.mldsa import (
        MLDSA65PrivateKey,
    )

    not_before, not_after = _validity()

    # CA
    ca_key = MLDSA65PrivateKey.generate()
    ca_cert = _ca_extensions(
        x509.CertificateBuilder()
        .subject_name(_make_name("pqc-bench ML-DSA-65 CA"))
        .issuer_name(_make_name("pqc-bench ML-DSA-65 CA"))
        .public_key(ca_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(not_before)
        .not_valid_after(not_after),
        ca_key.public_key(),
    ).sign(ca_key, None)  # ML-DSA doesn't use a separate hash

    # Leaf
    leaf_key = MLDSA65PrivateKey.generate()
    leaf_cert = _leaf_extensions(
        x509.CertificateBuilder()
        .subject_name(_make_name("pqc-bench ML-DSA-65 leaf"))
        .issuer_name(ca_cert.subject)
        .public_key(leaf_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(not_before)
        .not_valid_after(not_after),
        leaf_key.public_key(), ca_key.public_key(),
    ).sign(ca_key, None)

    return CertChain(
        ca_cert_pem=ca_cert.public_bytes(serialization.Encoding.PEM),
        ca_key_pem=ca_key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        ),
        leaf_cert_pem=leaf_cert.public_bytes(serialization.Encoding.PEM),
        leaf_key_pem=leaf_key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        ),
        sig_algorithm="ML-DSA-65",
    )
