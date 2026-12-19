"""K-PKE: the inner public-key encryption scheme for ML-KEM (FIPS 203).

K-PKE is not safe on its own against active attackers.  ML-KEM wraps it
in the Fujisaki-Okamoto transform (see kem.py) to get that protection.
But understanding K-PKE is the key to understanding ML-KEM.

What K-PKE does, in plain terms:

    KeyGen (Alice makes her keys):
        1. Pick a random seed.
        2. Use it to generate a public matrix A (random-looking numbers)
           and a small secret s (small numbers like -2 to 2).
        3. Compute t = A*s + e, where e is small noise.
        4. Publish (A, t) as the public key.  Keep s as the private key.
        The noise e makes it impossible to recover s from A and t.

    Encrypt (Bob sends a message using Alice's public key):
        1. Treat the message as a polynomial of 0s and 1s.
        2. Pick fresh noise.  Use the public key to mix the message
           with the noise into a ciphertext (u, v).
        3. Compress u and v to save space.

    Decrypt (Alice recovers the message):
        1. Use her secret s to compute v - s*u.
        2. The result is the message plus a small residual noise.
        3. Round each value to 0 or 1 to remove the noise.

The "internal" variants take explicit randomness instead of calling
secrets.token_bytes(), which is what the test vectors need.

FIPS 203 algorithms:
    K-PKE.KeyGen    Algorithm 13
    K-PKE.Encrypt   Algorithm 14
    K-PKE.Decrypt   Algorithm 15
"""

from __future__ import annotations

from pqc_bench.mlkem.field import Q, add, sub
from pqc_bench.mlkem.ntt import N, multiply_ntts, ntt, ntt_inverse
from pqc_bench.mlkem.encoding import byte_decode, byte_encode, compress, decompress
from pqc_bench.mlkem.sampling import G, PRF, XOF, sample_ntt, sample_poly_cbd


# ---------------------------------------------------------------------------
# ML-KEM-768 parameters (k=3, eta1=2, eta2=2, du=10, dv=4)
# Other parameter sets just change these constants.
# ---------------------------------------------------------------------------

class Params:
    """ML-KEM parameter set.  See FIPS 203, Table 2."""

    def __init__(self, name: str, k: int, eta1: int, eta2: int, du: int, dv: int):
        self.name = name
        self.k = k          # dimension of the module (number of polynomials in a vector)
        self.eta1 = eta1    # noise bound for secret and keygen noise
        self.eta2 = eta2    # noise bound for encryption noise
        self.du = du         # compression bits for ciphertext u
        self.dv = dv         # compression bits for ciphertext v


MLKEM512 = Params("ML-KEM-512", k=2, eta1=3, eta2=2, du=10, dv=4)
MLKEM768 = Params("ML-KEM-768", k=3, eta1=2, eta2=2, du=10, dv=4)
MLKEM1024 = Params("ML-KEM-1024", k=4, eta1=2, eta2=2, du=11, dv=5)


# ---------------------------------------------------------------------------
# Helpers: vector and matrix operations on polynomials
# ---------------------------------------------------------------------------

def _poly_add(a: list[int], b: list[int]) -> list[int]:
    """Add two polynomials coefficient-wise."""
    return [add(a[i], b[i]) for i in range(N)]


def _poly_sub(a: list[int], b: list[int]) -> list[int]:
    """Subtract two polynomials coefficient-wise."""
    return [sub(a[i], b[i]) for i in range(N)]


def _vec_ntt(v: list[list[int]]) -> list[list[int]]:
    """Apply NTT to each polynomial in a vector."""
    return [ntt(p) for p in v]


def _vec_add(a: list[list[int]], b: list[list[int]]) -> list[list[int]]:
    """Add two vectors of polynomials."""
    return [_poly_add(a[i], b[i]) for i in range(len(a))]


def _mat_vec_mul(a_hat: list[list[list[int]]], s_hat: list[list[int]]) -> list[list[int]]:
    """Multiply a matrix by a vector in NTT domain.

    a_hat is k×k matrix of NTT polynomials, s_hat is k-vector.
    Returns k-vector where result[i] = sum(a_hat[i][j] * s_hat[j] for j).
    All operations are in NTT domain.
    """
    k = len(s_hat)
    result = []
    for i in range(k):
        acc = [0] * N
        for j in range(k):
            product = multiply_ntts(a_hat[i][j], s_hat[j])
            acc = _poly_add(acc, product)
        result.append(acc)
    return result


def _vec_dot(a_hat: list[list[int]], b_hat: list[list[int]]) -> list[int]:
    """Dot product of two vectors in NTT domain.  Returns a single polynomial."""
    acc = [0] * N
    for i in range(len(a_hat)):
        product = multiply_ntts(a_hat[i], b_hat[i])
        acc = _poly_add(acc, product)
    return acc


# ---------------------------------------------------------------------------
# Encode / decode keys and ciphertexts
# ---------------------------------------------------------------------------

def _encode_ek(rho: bytes, t_hat: list[list[int]]) -> bytes:
    """Encode the encryption (public) key: ByteEncode_12(t_hat) || rho."""
    parts = b""
    for poly in t_hat:
        parts += byte_encode(12, poly)
    return parts + rho


def _decode_ek(ek: bytes, k: int) -> tuple[list[list[int]], bytes]:
    """Decode the encryption key back into t_hat and rho."""
    poly_bytes = 384  # 32 * 12
    t_hat = []
    for i in range(k):
        t_hat.append(byte_decode(12, ek[i * poly_bytes:(i + 1) * poly_bytes]))
    rho = ek[k * poly_bytes:k * poly_bytes + 32]
    return t_hat, rho


def _encode_dk(s_hat: list[list[int]]) -> bytes:
    """Encode the decryption (private) key: ByteEncode_12(s_hat)."""
    parts = b""
    for poly in s_hat:
        parts += byte_encode(12, poly)
    return parts


def _decode_dk(dk: bytes, k: int) -> list[list[int]]:
    """Decode the decryption key back into s_hat."""
    poly_bytes = 384
    s_hat = []
    for i in range(k):
        s_hat.append(byte_decode(12, dk[i * poly_bytes:(i + 1) * poly_bytes]))
    return s_hat


# ---------------------------------------------------------------------------
# K-PKE.KeyGen  (FIPS 203, Algorithm 13)
# ---------------------------------------------------------------------------

def keygen_internal(d: bytes, params: Params) -> tuple[bytes, bytes]:
    """K-PKE.KeyGen with explicit randomness (for test vectors).

    FIPS 203, Algorithm 13.

    Takes a 32-byte seed d and produces an encryption key (public) and
    decryption key (private).

    Steps in plain terms:
        1. Hash the seed to get rho (for the public matrix) and sigma (for the secret).
        2. Build the matrix A by hashing rho with each (row, column) index.
        3. Sample the secret vector s and noise vector e from small distributions.
        4. Compute t = A*s + e in NTT domain (this is the MLWE instance).
        5. Encode and return the keys.

    Parameters
    ----------
    d : bytes
        32-byte seed.  In real use this comes from a random number generator.
        Test vectors provide it explicitly.
    params : Params
        ML-KEM parameter set.

    Returns
    -------
    (ek, dk) : tuple[bytes, bytes]
        Encryption key and decryption key.
    """
    k = params.k

    # Step 1: derive two sub-seeds from d
    # rho is public (used to build A), sigma is secret (used to build s and e)
    # K-PKE.KeyGen (Algorithm 13) hashes just d.
    # ML-KEM.KeyGen_internal (Algorithm 16) hashes d || k instead;
    # that wrapping happens in kem.py, not here.
    rho, sigma = G(d)

    # Step 2: build the k×k matrix A in NTT domain
    # Each entry A[i][j] is a random-looking polynomial derived from rho
    a_hat: list[list[list[int]]] = []
    for i in range(k):
        row = []
        for j in range(k):
            row.append(sample_ntt(XOF(rho, i, j)))
        a_hat.append(row)

    # Step 3: sample the secret vector s and noise vector e
    # These use small noise (eta1): coefficients in {-eta1, ..., eta1}
    counter = 0
    s = []
    for i in range(k):
        s.append(sample_poly_cbd(params.eta1, PRF(params.eta1, sigma, counter)))
        counter += 1
    e = []
    for i in range(k):
        e.append(sample_poly_cbd(params.eta1, PRF(params.eta1, sigma, counter)))
        counter += 1

    # Step 4: compute t = A*s + e in NTT domain
    s_hat = _vec_ntt(s)
    e_hat = _vec_ntt(e)
    t_hat = _vec_add(_mat_vec_mul(a_hat, s_hat), e_hat)

    # Step 5: encode the keys
    ek = _encode_ek(rho, t_hat)
    dk = _encode_dk(s_hat)

    return ek, dk


# ---------------------------------------------------------------------------
# K-PKE.Encrypt  (FIPS 203, Algorithm 14)
# ---------------------------------------------------------------------------

def encrypt_internal(
    ek: bytes, m: bytes, r: bytes, params: Params
) -> bytes:
    """K-PKE.Encrypt with explicit randomness (for test vectors).

    FIPS 203, Algorithm 14.

    Encrypts a 32-byte message m using the public key ek and randomness r.

    Steps in plain terms:
        1. Decode the public key to get A and t.
        2. Sample fresh noise vectors (r_vec, e1, e2) from r.
        3. Compute u = A^T * r_vec + e1  (the "masked" direction).
        4. Compute v = t^T * r_vec + e2 + scaled_message.
           The message is embedded by scaling each bit to q/2 ≈ 1665,
           so a 0-bit becomes ~0 and a 1-bit becomes ~1665.
        5. Compress u and v and return the ciphertext.

    Parameters
    ----------
    ek : bytes
        Encryption (public) key from KeyGen.
    m : bytes
        32-byte message (treated as 256 bits).
    r : bytes
        32-byte randomness.  In ML-KEM this comes from hashing the message,
        making encryption deterministic (which the FO transform needs).
    params : Params
        ML-KEM parameter set.

    Returns
    -------
    bytes
        The ciphertext.
    """
    k = params.k

    # Step 1: decode the public key
    t_hat, rho = _decode_ek(ek, k)

    # Rebuild the matrix A from rho (same A as in KeyGen)
    a_hat: list[list[list[int]]] = []
    for i in range(k):
        row = []
        for j in range(k):
            row.append(sample_ntt(XOF(rho, i, j)))
        a_hat.append(row)

    # Step 2: sample encryption noise from r
    counter = 0
    r_vec = []
    for i in range(k):
        r_vec.append(sample_poly_cbd(params.eta1, PRF(params.eta1, r, counter)))
        counter += 1
    e1 = []
    for i in range(k):
        e1.append(sample_poly_cbd(params.eta2, PRF(params.eta2, r, counter)))
        counter += 1
    e2 = sample_poly_cbd(params.eta2, PRF(params.eta2, r, counter))

    # Step 3: compute u = NTT_inv(A^T * NTT(r_vec)) + e1
    r_hat = _vec_ntt(r_vec)

    # A^T (transpose): swap row/col indices
    at_hat: list[list[list[int]]] = []
    for i in range(k):
        row = []
        for j in range(k):
            row.append(a_hat[j][i])
        at_hat.append(row)

    u_hat = _mat_vec_mul(at_hat, r_hat)
    u = [_poly_add(ntt_inverse(u_hat[i]), e1[i]) for i in range(k)]

    # Step 4: compute v = NTT_inv(t^T * NTT(r_vec)) + e2 + Decompress_1(message)
    # The message bits are scaled up: 0 → 0, 1 → round(q/2) = 1665
    mu = byte_decode(1, m)
    mu_scaled = [decompress(1, mu[i]) for i in range(N)]

    v_ntt = _vec_dot(t_hat, r_hat)
    v = _poly_add(_poly_add(ntt_inverse(v_ntt), e2), mu_scaled)

    # Step 5: compress and encode the ciphertext
    c1 = b""
    for i in range(k):
        c1 += byte_encode(params.du, [compress(params.du, c) for c in u[i]])
    c2 = byte_encode(params.dv, [compress(params.dv, c) for c in v])

    return c1 + c2


# ---------------------------------------------------------------------------
# K-PKE.Decrypt  (FIPS 203, Algorithm 15)
# ---------------------------------------------------------------------------

def decrypt(dk: bytes, ct: bytes, params: Params) -> bytes:
    """K-PKE.Decrypt: recover the message from a ciphertext.

    FIPS 203, Algorithm 15.

    Steps in plain terms:
        1. Decode the ciphertext to get (u, v) and decompress them.
        2. Use the secret key s to compute v - s*u.
           If encryption was honest, most of the noise cancels out,
           leaving something close to the original scaled message.
        3. Compress to 1 bit per coefficient: values near 0 become 0,
           values near q/2 become 1.  This recovers the message.

    Parameters
    ----------
    dk : bytes
        Decryption (private) key from KeyGen.
    ct : bytes
        Ciphertext from Encrypt.
    params : Params
        ML-KEM parameter set.

    Returns
    -------
    bytes
        The 32-byte recovered message.
    """
    k = params.k

    # Step 1: decode and decompress the ciphertext
    du_bytes = 32 * params.du  # bytes per polynomial for u
    u = []
    for i in range(k):
        compressed = byte_decode(params.du, ct[i * du_bytes:(i + 1) * du_bytes])
        u.append([decompress(params.du, c) for c in compressed])

    v_offset = k * du_bytes
    compressed_v = byte_decode(params.dv, ct[v_offset:])
    v = [decompress(params.dv, c) for c in compressed_v]

    # Step 2: compute v - s^T * u
    s_hat = _decode_dk(dk, k)
    u_hat = _vec_ntt(u)
    inner = ntt_inverse(_vec_dot(s_hat, u_hat))
    w = _poly_sub(v, inner)

    # Step 3: round to recover the message
    # Compress_1 maps values near 0 to bit 0, values near q/2 to bit 1
    m = byte_encode(1, [compress(1, w[i]) for i in range(N)])
    return m
