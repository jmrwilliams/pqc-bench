"""Handshake orchestrator: drives client/server TLS 1.3 flows.

Supports all 8 named groups (X25519, X25519MLKEM768, SecP256r1MLKEM768,
MLKEM768, SecP384r1MLKEM1024, MLKEM1024, secp256r1, secp384r1) with
optional mutators for adversarial testing, HRR detection, and padding.
"""

from __future__ import annotations

import os
import struct
from dataclasses import dataclass

from cryptography import x509
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, padding

from pqc_bench.engine.crypto import (
    TranscriptHash,
    X25519KeyPair,
    compute_finished_verify,
    compute_hybrid_shared_secret,
    derive_finished_key,
    derive_handshake_secrets,
    derive_traffic_keys,
)
from pqc_bench.engine.extensions import (
    EXT_KEY_SHARE,
    GROUP_IDS,
    GROUP_MLKEM768,
    GROUP_MLKEM1024,
    GROUP_NAMES,
    GROUP_SECP256R1,
    GROUP_SECP256R1MLKEM768,
    GROUP_SECP384R1,
    GROUP_SECP384R1MLKEM1024,
    GROUP_X25519,
    GROUP_X25519MLKEM768,
    HRR_SENTINEL_RANDOM,
    SIG_ALGORITHM_NAMES,
    SIG_ECDSA_SECP256R1_SHA256,
    SIG_MLDSA65,
    SIG_RSA_PSS_RSAE_SHA256,
    build_key_share_ch,
    build_key_share_sh,
    build_padding,
    build_server_name,
    build_signature_algorithms,
    build_supported_groups,
    build_supported_versions_ch,
    build_supported_versions_sh,
    parse_extensions,
    parse_key_share_ch,
    parse_key_share_sh,
)
from pqc_bench.engine.messages import (
    HandshakeType,
    build_certificate,
    build_certificate_verify,
    build_client_hello,
    build_encrypted_extensions,
    build_finished,
    build_server_hello,
    parse_client_hello,
    parse_handshake,
    parse_server_hello,
)
from pqc_bench.engine.record import (
    ContentType,
    decrypt_record,
    encrypt_record,
    parse_record,
    serialize_record,
)
from pqc_bench.engine.transport import Transport
from pqc_bench.mlkem.kem import (
    MLKEM768,
    MLKEM1024,
    decaps as mlkem_decaps,
    encaps as mlkem_encaps,
    keygen as mlkem_keygen,
)
from pqc_bench.tls.certs import CertChain

# Groups that use each key type
_X25519_GROUPS = {'X25519', 'X25519MLKEM768'}
_P256_GROUPS = {'secp256r1', 'SecP256r1MLKEM768'}
_P384_GROUPS = {'secp384r1', 'SecP384r1MLKEM1024'}
_MLKEM768_GROUPS = {'MLKEM768', 'X25519MLKEM768', 'SecP256r1MLKEM768'}
_MLKEM1024_GROUPS = {'MLKEM1024', 'SecP384r1MLKEM1024'}

# MLKEM CT sizes for hybrid parsing
_MLKEM768_CT_SIZE = 1088
_MLKEM1024_CT_SIZE = 1568
_MLKEM768_EK_SIZE = 1184
_MLKEM1024_EK_SIZE = 1568
# Uncompressed EC points: 0x04 || X || Y
_P256_SHARE_SIZE = 65
_P384_SHARE_SIZE = 97


def _ec_public_bytes(key: ec.EllipticCurvePrivateKey) -> bytes:
    """Uncompressed EC public key bytes."""
    return key.public_key().public_bytes(
        serialization.Encoding.X962,
        serialization.PublicFormat.UncompressedPoint,
    )


def _ec_peer_key(
    curve: ec.EllipticCurve, data: bytes,
) -> ec.EllipticCurvePublicKey:
    """Load an EC public key from uncompressed point bytes."""
    return ec.EllipticCurvePublicKey.from_encoded_point(curve, data)


def _split_records(data: bytes) -> tuple[list[tuple[int, bytes]], bytes]:
    """Split *data* into complete TLS records and the trailing partial one."""
    records: list[tuple[int, bytes]] = []
    while len(data) >= 5:
        length = int.from_bytes(data[3:5], 'big')
        if len(data) < 5 + length:
            break
        ct, payload, data = parse_record(data)
        records.append((ct, payload))
    return records, data


@dataclass
class HandshakeResult:
    """Outcome of a TLS 1.3 handshake attempt."""
    success: bool
    negotiated_group: str | None = None
    server_sigalg: str | None = None
    error: str | None = None
    client_to_server_bytes: int = 0
    server_to_client_bytes: int = 0
    # Server role only: what the client sent after our encrypted flight.
    #   CLIENT_KEY_EXPECTED   its record decrypted under the key we derived
    #   CLIENT_KEY_DIFFERENT  its record did not decrypt: it derived another key
    #   CLIENT_ALERT          it sent a plaintext alert (an active abort)
    #   None                  it sent nothing (closed, reset or timed out)
    client_key: str | None = None
    # Client role only: what the server did, in plain words, e.g.
    # "alert 47 illegal_parameter", "closed the connection without
    # responding", "HelloRetryRequest for X25519MLKEM768",
    # "completed the handshake".  server_alert is the alert code, if any.
    server_response: str | None = None
    server_alert: int | None = None


ALERT_NAMES = {
    0: 'close_notify', 10: 'unexpected_message', 20: 'bad_record_mac',
    22: 'record_overflow', 40: 'handshake_failure', 42: 'bad_certificate',
    43: 'unsupported_certificate', 44: 'certificate_revoked',
    45: 'certificate_expired', 46: 'certificate_unknown',
    47: 'illegal_parameter', 48: 'unknown_ca', 49: 'access_denied',
    50: 'decode_error', 51: 'decrypt_error', 70: 'protocol_version',
    71: 'insufficient_security', 80: 'internal_error',
    86: 'inappropriate_fallback', 90: 'user_canceled',
    109: 'missing_extension', 110: 'unsupported_extension',
    112: 'unrecognized_name', 116: 'certificate_required',
    120: 'no_application_protocol',
}


def alert_text(code: int) -> str:
    """'alert 47 illegal_parameter'."""
    return f'alert {code} {ALERT_NAMES.get(code, "unknown")}'


CLIENT_KEY_EXPECTED = "expected"
CLIENT_KEY_DIFFERENT = "different"
CLIENT_ALERT = "alert"

_ALERT_BAD_RECORD_MAC = 20


class Handshake:
    """Adversarial TLS 1.3 handshake orchestrator."""

    def __init__(
        self,
        transport: Transport,
        role: str,
        groups: list[str],
        cert_chain: CertChain | None = None,
        mutators: dict | None = None,
        split_client_hello: int | None = None,
        key_share_groups: list[str] | None = None,
        padding: int | None = None,
        decaps_fn=None,
        server_name: str | None = 'localhost',
    ) -> None:
        self.transport = transport
        self.role = role
        self.groups = groups
        self.cert_chain = cert_chain
        self.mutators = mutators or {}
        self.split_client_hello = split_client_hello
        self.key_share_groups = key_share_groups
        self.padding = padding
        # Decapsulation used by the client flow: decaps_fn(dk, ct, params) -> ss.
        # Defaults to the reference ML-KEM. Tests swap in deliberately broken
        # implementations (e.g. a truncated ciphertext comparison) to build a
        # client that `assure` must flag.
        self._decaps = decaps_fn or mlkem_decaps
        # SNI the client sends; None sends no server_name extension (RFC 6066
        # forbids IP literals there, so live probes of an IP pass None).
        self.server_name = server_name

    def execute(self) -> HandshakeResult:
        """Run the handshake and return the result."""
        try:
            if self.role == 'client':
                return self._execute_client()
            return self._execute_server()
        except Exception as e:
            return HandshakeResult(success=False, error=str(e))

    # ---------------------------------------------------------------
    # Helpers
    # ---------------------------------------------------------------

    def _recv(self) -> bytes:
        if hasattr(self.transport, 'recv_all'):
            return self.transport.recv_all()
        return self.transport.recv()

    def _load_cert_chain_der(self) -> list[bytes]:
        certs: list[bytes] = []
        pem = self.cert_chain.chain_pem
        begin = b'-----BEGIN CERTIFICATE-----'
        end_marker = b'-----END CERTIFICATE-----'
        while begin in pem:
            start = pem.index(begin)
            stop = pem.index(end_marker, start) + len(end_marker)
            cert = x509.load_pem_x509_certificate(pem[start:stop])
            certs.append(cert.public_bytes(serialization.Encoding.DER))
            pem = pem[stop:]
        return certs

    def _sign(self, content: bytes) -> tuple[bytes, int]:
        key = serialization.load_pem_private_key(
            self.cert_chain.leaf_key_pem, None,
        )
        if isinstance(key, ec.EllipticCurvePrivateKey):
            sig = key.sign(content, ec.ECDSA(hashes.SHA256()))
            return sig, SIG_ECDSA_SECP256R1_SHA256
        from cryptography.hazmat.primitives.asymmetric import rsa as rsa_mod
        if isinstance(key, rsa_mod.RSAPrivateKey):
            sig = key.sign(
                content,
                padding.PSS(
                    mgf=padding.MGF1(hashes.SHA256()),
                    salt_length=padding.PSS.MAX_LENGTH,
                ),
                hashes.SHA256(),
            )
            return sig, SIG_RSA_PSS_RSAE_SHA256
        # ML-DSA or other PQ signature
        sig = key.sign(content, None)
        return sig, SIG_MLDSA65

    # ---------------------------------------------------------------
    # Client flow
    # ---------------------------------------------------------------

    def _execute_client(self) -> HandshakeResult:
        c2s = s2c = 0

        # Determine which groups get key shares
        share_groups = self.key_share_groups or self.groups

        # (a) Generate key material
        x25519_kp = None
        p256_key = p384_key = None
        mlkem768_ek = mlkem768_dk = None
        mlkem1024_ek = mlkem1024_dk = None

        for g in share_groups:
            if g in _X25519_GROUPS and x25519_kp is None:
                x25519_kp = X25519KeyPair.generate()
            if g in _P256_GROUPS and p256_key is None:
                p256_key = ec.generate_private_key(ec.SECP256R1())
            if g in _P384_GROUPS and p384_key is None:
                p384_key = ec.generate_private_key(ec.SECP384R1())
            if g in _MLKEM768_GROUPS and mlkem768_ek is None:
                mlkem768_ek, mlkem768_dk = mlkem_keygen(MLKEM768)
            if g in _MLKEM1024_GROUPS and mlkem1024_ek is None:
                mlkem1024_ek, mlkem1024_dk = mlkem_keygen(MLKEM1024)

        # (b) Build key share entries
        key_share_entries: list[tuple[int, bytes]] = []
        for g in share_groups:
            gid = GROUP_IDS[g]
            if g == 'X25519MLKEM768':
                share = mlkem768_ek + x25519_kp.public_bytes()
            elif g == 'SecP256r1MLKEM768':
                share = _ec_public_bytes(p256_key) + mlkem768_ek
            elif g == 'SecP384r1MLKEM1024':
                share = _ec_public_bytes(p384_key) + mlkem1024_ek
            elif g == 'MLKEM768':
                share = mlkem768_ek
            elif g == 'MLKEM1024':
                share = mlkem1024_ek
            elif g == 'secp256r1':
                share = _ec_public_bytes(p256_key)
            elif g == 'secp384r1':
                share = _ec_public_bytes(p384_key)
            else:  # X25519
                share = x25519_kp.public_bytes()
            if 'key_share' in self.mutators:
                share = self.mutators['key_share'](share)
            key_share_entries.append((gid, share))

        # (c-d) Build ClientHello
        gids = [GROUP_IDS[g] for g in self.groups]
        exts = (
            (build_server_name(self.server_name) if self.server_name else b'')
            + build_supported_groups(gids)
            + build_signature_algorithms([
                SIG_ECDSA_SECP256R1_SHA256,
                SIG_MLDSA65,
                SIG_RSA_PSS_RSAE_SHA256,
            ])
            + build_supported_versions_ch()
            + build_key_share_ch(key_share_entries)
        )
        if self.padding:
            exts += build_padding(self.padding)

        ch_msg = build_client_hello(
            os.urandom(32), os.urandom(32), [0x1301], exts,
        )
        if 'client_hello' in self.mutators:
            ch_msg = self.mutators['client_hello'](ch_msg)

        # (f) Send
        ch_rec = serialize_record(ContentType.HANDSHAKE, ch_msg)
        if self.split_client_hello is not None:
            c2s += self.transport.send_split(ch_rec, self.split_client_hello)
        else:
            c2s += self.transport.send(ch_rec)

        # (g) Transcript
        transcript = TranscriptHash()
        transcript.update(ch_msg)

        # (h) Receive server response
        resp = self._recv()
        s2c += len(resp)

        # (i) Parse records.  Over TCP a flight can arrive in pieces, so a
        # trailing partial record is kept in `pending` for the next read.
        sh_parsed = None
        server_alert = None
        enc_payloads: list[bytes] = []
        records, pending = _split_records(resp)
        for ct, payload in records:
            if ct == ContentType.CHANGE_CIPHER_SPEC:
                continue
            if ct == ContentType.ALERT and sh_parsed is None and len(payload) >= 2:
                server_alert = payload[1]
                break
            if ct == ContentType.HANDSHAKE and sh_parsed is None:
                _, sh_body, _ = parse_handshake(payload)
                sh_parsed = parse_server_hello(sh_body)
                transcript.update(payload)
            elif ct == ContentType.APPLICATION_DATA:
                enc_payloads.append(payload)
        if sh_parsed is None:
            if server_alert is not None:
                response = alert_text(server_alert)
            elif not resp:
                response = {
                    'timeout': 'did not respond before the timeout',
                    'reset': 'reset the connection',
                }.get(getattr(self.transport, 'last_end', None),
                      'closed the connection without responding')
            else:
                response = 'sent something other than a ServerHello'
            return HandshakeResult(
                success=False, error=f'Server {response}',
                server_response=response, server_alert=server_alert,
                client_to_server_bytes=c2s, server_to_client_bytes=s2c,
            )

        # (j) Parse SH extensions
        sh_exts = parse_extensions(sh_parsed['extensions_data'])

        # Check for HelloRetryRequest
        if sh_parsed['random'] == HRR_SENTINEL_RANDOM:
            hrr_ext = sh_exts.get(EXT_KEY_SHARE, b'')
            requested_group = 'unknown'
            if len(hrr_ext) >= 2:
                gid = struct.unpack('>H', hrr_ext[:2])[0]
                requested_group = GROUP_NAMES.get(
                    gid, f'unknown(0x{gid:04x})',
                )
            return HandshakeResult(
                success=True,
                negotiated_group=f'HRR:{requested_group}',
                server_sigalg=None,
                server_response=f'HelloRetryRequest for {requested_group}',
                client_to_server_bytes=c2s,
                server_to_client_bytes=s2c,
            )

        gid, srv_share = parse_key_share_sh(sh_exts[EXT_KEY_SHARE])
        neg_group = GROUP_NAMES.get(gid, f'unknown(0x{gid:04x})')

        # (k) Shared secret
        if gid == GROUP_X25519MLKEM768:
            mlkem_ct = srv_share[:_MLKEM768_CT_SIZE]
            x25519_pk = srv_share[_MLKEM768_CT_SIZE:]
            m_ss = self._decaps(mlkem768_dk, mlkem_ct, MLKEM768)
            x_ss = x25519_kp.exchange(x25519_pk)
            ss = compute_hybrid_shared_secret(m_ss, x_ss)
        elif gid == GROUP_SECP256R1MLKEM768:
            # RFC 10024 4.2: ECDHE share first, then the ML-KEM ciphertext
            ecdh_pk_bytes = srv_share[:_P256_SHARE_SIZE]
            mlkem_ct = srv_share[_P256_SHARE_SIZE:]
            m_ss = self._decaps(mlkem768_dk, mlkem_ct, MLKEM768)
            peer_pk = _ec_peer_key(ec.SECP256R1(), ecdh_pk_bytes)
            e_ss = p256_key.exchange(ec.ECDH(), peer_pk)
            ss = compute_hybrid_shared_secret(m_ss, e_ss, ecdhe_first=True)
        elif gid == GROUP_SECP384R1MLKEM1024:
            ecdh_pk_bytes = srv_share[:_P384_SHARE_SIZE]
            mlkem_ct = srv_share[_P384_SHARE_SIZE:]
            m_ss = self._decaps(mlkem1024_dk, mlkem_ct, MLKEM1024)
            peer_pk = _ec_peer_key(ec.SECP384R1(), ecdh_pk_bytes)
            e_ss = p384_key.exchange(ec.ECDH(), peer_pk)
            ss = compute_hybrid_shared_secret(m_ss, e_ss, ecdhe_first=True)
        elif gid == GROUP_MLKEM768:
            ss = self._decaps(mlkem768_dk, srv_share, MLKEM768)
        elif gid == GROUP_MLKEM1024:
            ss = self._decaps(mlkem1024_dk, srv_share, MLKEM1024)
        elif gid == GROUP_SECP256R1:
            peer_pk = _ec_peer_key(ec.SECP256R1(), srv_share)
            ss = p256_key.exchange(ec.ECDH(), peer_pk)
        elif gid == GROUP_SECP384R1:
            peer_pk = _ec_peer_key(ec.SECP384R1(), srv_share)
            ss = p384_key.exchange(ec.ECDH(), peer_pk)
        else:  # X25519
            ss = x25519_kp.exchange(srv_share)

        # (l-m) Handshake keys
        hs_sec, c_hs, s_hs = derive_handshake_secrets(
            ss, transcript.current_hash(),
        )
        s_key, s_iv = derive_traffic_keys(s_hs)
        c_key, c_iv = derive_traffic_keys(c_hs)

        def decrypt_server(payload: bytes, seq_num: int) -> tuple[int, bytes]:
            # A record that doesn't decrypt means we derived a different
            # shared secret (e.g. the implicit-rejection decoy).  Abort the
            # way real stacks do: an encrypted bad_record_mac alert.
            try:
                return decrypt_record(payload, s_key, s_iv, seq_num)
            except InvalidTag:
                alert = bytes([2, _ALERT_BAD_RECORD_MAC])
                self.transport.send(
                    encrypt_record(ContentType.ALERT, alert, c_key, c_iv, 0),
                )
                raise ValueError(
                    'Server record did not decrypt (bad_record_mac); alert sent'
                ) from None

        # (n) Decrypt server encrypted records
        seq = 0
        sigalg_id = None
        late_alert = None   # an alert the server sent after its ServerHello
        srv_fin = hash_before_fin = None

        for ep in enc_payloads:
            inner_ct, pt = decrypt_server(ep, seq)
            seq += 1
            if inner_ct == ContentType.ALERT and len(pt) >= 2:
                late_alert = pt[1]
            if inner_ct != ContentType.HANDSHAKE:
                continue
            hs_rem = pt
            while hs_rem:
                mt, mp, hs_rem = parse_handshake(hs_rem)
                if mt == HandshakeType.FINISHED:
                    hash_before_fin = transcript.current_hash()
                    srv_fin = mp
                full = bytes([mt]) + len(mp).to_bytes(3, 'big') + mp
                transcript.update(full)
                if mt == HandshakeType.CERTIFICATE_VERIFY and len(mp) >= 2:
                    sigalg_id = struct.unpack('>H', mp[:2])[0]

        # (o) Keep reading until the server Finished arrives.  A large
        # flight (ML-DSA certificates) can exceed the TCP initial window and
        # arrive a round trip later, in more than one piece.
        for _ in range(8):
            if srv_fin is not None or late_alert is not None:
                break
            extra = self._recv()
            if not extra:
                break
            s2c += len(extra)
            more, pending = _split_records(pending + extra)
            for ct, payload in more:
                if ct == ContentType.ALERT and len(payload) >= 2:
                    late_alert = payload[1]
                if ct != ContentType.APPLICATION_DATA:
                    continue
                inner_ct, pt = decrypt_server(payload, seq)
                seq += 1
                if inner_ct == ContentType.ALERT and len(pt) >= 2:
                    late_alert = pt[1]
                if inner_ct != ContentType.HANDSHAKE:
                    continue
                hr = pt
                while hr:
                    mt, mp, hr = parse_handshake(hr)
                    if mt == HandshakeType.FINISHED:
                        hash_before_fin = transcript.current_hash()
                        srv_fin = mp
                    full = bytes([mt]) + len(mp).to_bytes(3, 'big') + mp
                    transcript.update(full)
                    if mt == HandshakeType.CERTIFICATE_VERIFY and len(mp) >= 2:
                        sigalg_id = struct.unpack('>H', mp[:2])[0]


        # (p) Verify server Finished
        sfk = derive_finished_key(s_hs)
        expected = compute_finished_verify(sfk, hash_before_fin)
        if srv_fin != expected:
            if srv_fin is None and late_alert is not None:
                response = alert_text(late_alert) + ' after its ServerHello'
            elif srv_fin is None:
                response = {
                    'timeout': 'stopped sending before its Finished (timeout)',
                    'reset': 'reset the connection after its ServerHello',
                }.get(getattr(self.transport, 'last_end', None),
                      'closed the connection after its ServerHello')
            else:
                response = 'sent a Finished that does not verify'
            return HandshakeResult(
                success=False, error=f'Server {response}',
                negotiated_group=neg_group, server_response=response,
                server_alert=late_alert,
                client_to_server_bytes=c2s, server_to_client_bytes=s2c,
            )

        # (q) Sig alg name
        srv_sigalg = SIG_ALGORITHM_NAMES.get(
            sigalg_id,
            f'unknown(0x{sigalg_id:04x})' if sigalg_id else None,
        )

        # (r-s) Client Finished
        cfk = derive_finished_key(c_hs)
        c_verify = compute_finished_verify(cfk, transcript.current_hash())
        fin_msg = build_finished(c_verify)
        transcript.update(fin_msg)
        fin_rec = encrypt_record(ContentType.HANDSHAKE, fin_msg, c_key, c_iv, 0)
        c2s += self.transport.send(fin_rec)

        return HandshakeResult(
            success=True, negotiated_group=neg_group,
            server_sigalg=srv_sigalg,
            server_response=f'completed the handshake ({neg_group}, {srv_sigalg})',
            client_to_server_bytes=c2s, server_to_client_bytes=s2c,
        )

    # ---------------------------------------------------------------
    # Server flow
    # ---------------------------------------------------------------

    def _execute_server(self) -> HandshakeResult:
        c2s = s2c = 0

        # (a) Receive ClientHello
        ch_data = self._recv()
        c2s += len(ch_data)

        # (b) Parse
        transcript = TranscriptHash()
        ct, payload, _ = parse_record(ch_data)
        _, ch_body, _ = parse_handshake(payload)
        ch = parse_client_hello(ch_body)
        transcript.update(payload)

        # (c) Select group
        ch_exts = parse_extensions(ch['extensions_data'])
        client_shares = {
            gid: data for gid, data in parse_key_share_ch(ch_exts[EXT_KEY_SHARE])
        }
        sel_group = sel_gid = None
        for g in self.groups:
            gid = GROUP_IDS[g]
            if gid in client_shares:
                sel_group, sel_gid = g, gid
                break
        if sel_group is None:
            return HandshakeResult(success=False, error='No common group')

        # (d) Shared secret
        cs = client_shares[sel_gid]
        if sel_group == 'X25519MLKEM768':
            ek, x_pk = cs[:_MLKEM768_EK_SIZE], cs[_MLKEM768_EK_SIZE:]
            m_ss, m_ct = mlkem_encaps(ek, MLKEM768)
            sx = X25519KeyPair.generate()
            x_ss = sx.exchange(x_pk)
            if 'ciphertext' in self.mutators:
                m_ct = self.mutators['ciphertext'](m_ct)
            srv_share = m_ct + sx.public_bytes()
            ss = compute_hybrid_shared_secret(m_ss, x_ss)
        elif sel_group == 'SecP256r1MLKEM768':
            # RFC 10024 4.1/4.2: ECDHE share first, ML-KEM part second
            ecdh_pk_bytes = cs[:_P256_SHARE_SIZE]
            ek = cs[_P256_SHARE_SIZE:]
            m_ss, m_ct = mlkem_encaps(ek, MLKEM768)
            peer_pk = _ec_peer_key(ec.SECP256R1(), ecdh_pk_bytes)
            sx = ec.generate_private_key(ec.SECP256R1())
            e_ss = sx.exchange(ec.ECDH(), peer_pk)
            if 'ciphertext' in self.mutators:
                m_ct = self.mutators['ciphertext'](m_ct)
            srv_share = _ec_public_bytes(sx) + m_ct
            ss = compute_hybrid_shared_secret(m_ss, e_ss, ecdhe_first=True)
        elif sel_group == 'SecP384r1MLKEM1024':
            ecdh_pk_bytes = cs[:_P384_SHARE_SIZE]
            ek = cs[_P384_SHARE_SIZE:]
            m_ss, m_ct = mlkem_encaps(ek, MLKEM1024)
            peer_pk = _ec_peer_key(ec.SECP384R1(), ecdh_pk_bytes)
            sx = ec.generate_private_key(ec.SECP384R1())
            e_ss = sx.exchange(ec.ECDH(), peer_pk)
            if 'ciphertext' in self.mutators:
                m_ct = self.mutators['ciphertext'](m_ct)
            srv_share = _ec_public_bytes(sx) + m_ct
            ss = compute_hybrid_shared_secret(m_ss, e_ss, ecdhe_first=True)
        elif sel_group == 'MLKEM768':
            m_ss, m_ct = mlkem_encaps(cs, MLKEM768)
            if 'ciphertext' in self.mutators:
                m_ct = self.mutators['ciphertext'](m_ct)
            srv_share = m_ct
            ss = m_ss
        elif sel_group == 'MLKEM1024':
            m_ss, m_ct = mlkem_encaps(cs, MLKEM1024)
            if 'ciphertext' in self.mutators:
                m_ct = self.mutators['ciphertext'](m_ct)
            srv_share = m_ct
            ss = m_ss
        elif sel_group == 'secp256r1':
            peer_pk = _ec_peer_key(ec.SECP256R1(), cs)
            sx = ec.generate_private_key(ec.SECP256R1())
            ss = sx.exchange(ec.ECDH(), peer_pk)
            srv_share = _ec_public_bytes(sx)
        elif sel_group == 'secp384r1':
            peer_pk = _ec_peer_key(ec.SECP384R1(), cs)
            sx = ec.generate_private_key(ec.SECP384R1())
            ss = sx.exchange(ec.ECDH(), peer_pk)
            srv_share = _ec_public_bytes(sx)
        else:  # X25519
            sx = X25519KeyPair.generate()
            ss = sx.exchange(cs)
            srv_share = sx.public_bytes()

        # (e-f) ServerHello
        sh_exts = (
            build_key_share_sh(sel_gid, srv_share)
            + build_supported_versions_sh()
        )
        sh_msg = build_server_hello(
            os.urandom(32), ch['session_id'], 0x1301, sh_exts,
        )
        s2c += self.transport.send(serialize_record(ContentType.HANDSHAKE, sh_msg))
        transcript.update(sh_msg)

        # (g) CCS
        s2c += self.transport.send(
            serialize_record(ContentType.CHANGE_CIPHER_SPEC, b'\x01'),
        )

        # (h) Handshake keys
        hs_sec, c_hs, s_hs = derive_handshake_secrets(
            ss, transcript.current_hash(),
        )
        s_key, s_iv = derive_traffic_keys(s_hs)
        seq = 0

        # (i) Build encrypted messages
        ee_msg = build_encrypted_extensions(b'')
        transcript.update(ee_msg)

        cert_msg = build_certificate(self._load_cert_chain_der())
        transcript.update(cert_msg)

        cv_content = (
            b'\x20' * 64
            + b'TLS 1.3, server CertificateVerify\x00'
            + transcript.current_hash()
        )
        sig, sig_alg_id = self._sign(cv_content)
        cv_msg = build_certificate_verify(sig_alg_id, sig)
        transcript.update(cv_msg)

        sfk = derive_finished_key(s_hs)
        verify = compute_finished_verify(sfk, transcript.current_hash())
        fin_msg = build_finished(verify)
        transcript.update(fin_msg)

        # (j) Encrypt and send
        records = []
        for msg in (ee_msg, cert_msg, cv_msg, fin_msg):
            records.append(encrypt_record(ContentType.HANDSHAKE, msg, s_key, s_iv, seq))
            seq += 1
        early = b''
        if 'ciphertext' in self.mutators:
            # A client with a different key fails on EncryptedExtensions,
            # alerts and closes.  If Certificate etc. were already sitting
            # unread in its socket, its TCP stack would answer the close with
            # a reset, which can destroy the alert before we read it, and a
            # rejection would look like a silent dropout.  So send EE alone
            # and give the client a moment to object before sending the rest.
            s2c += self.transport.send(records[0])
            # The wait ends as soon as the client answers; 250 ms leaves room
            # for slow clients (a pure-Python ML-KEM takes ~50-100 ms to
            # decapsulate on a cold start).
            early = self.transport.poll(0.25)
            records = records[1:]
        if not early:
            s2c += self.transport.send(b''.join(records))

        # (k-l) Client Finished
        c_key, c_iv = derive_traffic_keys(c_hs)
        # Skip CCS records (OpenSSL sends one for middlebox compatibility).
        # The CCS and the encrypted Finished can arrive in separate reads, so
        # keep reading until the encrypted record shows up or the peer has
        # nothing more to say.  Giving up after one read would report "no
        # Finished" for a client that was merely a few milliseconds behind,
        # which `assure` would then misread as the client rejecting us.
        #
        # What the client sends next is also the evidence `assure` needs: a
        # record that decrypts under our key means the client derived the
        # same shared secret; one that doesn't means it derived a different
        # one.  A client that sends nothing has told us nothing.
        enc_pl = None
        plain_alert = None
        for _ in range(4):
            cl_data, early = (early or self._recv()), b''
            if not cl_data:
                break
            c2s += len(cl_data)
            remaining = cl_data
            while remaining:
                ct, payload, remaining = parse_record(remaining)
                if ct == ContentType.CHANGE_CIPHER_SPEC:
                    continue
                if ct == ContentType.ALERT and len(payload) >= 2:
                    plain_alert = payload[1]
                    break
                if ct == ContentType.APPLICATION_DATA:
                    enc_pl = payload
                    break
            if enc_pl is not None or plain_alert is not None:
                break

        def fail(error: str, client_key: str | None) -> HandshakeResult:
            return HandshakeResult(
                success=False, error=error, client_key=client_key,
                client_to_server_bytes=c2s, server_to_client_bytes=s2c,
            )

        if enc_pl is None:
            if plain_alert is not None:
                return fail(f'Client sent plaintext alert {plain_alert}', CLIENT_ALERT)
            return fail('No encrypted client Finished received', None)
        try:
            inner_ct, pt = decrypt_record(enc_pl, c_key, c_iv, 0)
        except InvalidTag:
            return fail(
                'Client record did not decrypt: the client derived a '
                'different shared secret', CLIENT_KEY_DIFFERENT,
            )
        if inner_ct == ContentType.ALERT:
            desc = pt[1] if len(pt) >= 2 else -1
            return fail(
                f'Client sent alert {desc} under the expected key',
                CLIENT_KEY_EXPECTED,
            )
        _, fin_pl, _ = parse_handshake(pt)

        cfk = derive_finished_key(c_hs)
        expected = compute_finished_verify(cfk, transcript.current_hash())
        if fin_pl != expected:
            return fail('Client Finished verification failed', CLIENT_KEY_EXPECTED)

        srv_sigalg = SIG_ALGORITHM_NAMES.get(
            sig_alg_id, f'unknown(0x{sig_alg_id:04x})',
        )
        return HandshakeResult(
            success=True, negotiated_group=sel_group,
            server_sigalg=srv_sigalg, client_key=CLIENT_KEY_EXPECTED,
            client_to_server_bytes=c2s, server_to_client_bytes=s2c,
        )
