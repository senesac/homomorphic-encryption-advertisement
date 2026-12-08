"""
A simple Kyber style encryption scheme (Module LWE) for encrypted ad scoring.

It is additively homomorphic: the server can add ciphertexts and multiply them by
plain whole numbers, which is all it needs to compute profile . weights.
The usual math names are in brackets.

Algorithm:
  Keys:    public_vector (t) = public_matrix (A) * secret (s) + key_noise (e)
           public key = (A, t), secret key = s
  Encrypt: mask (u) = A^T * randomness (r) + mask_noise (e1)
           body (v) = t . r + body_noise (e2) + delta * message (m)
  Decrypt: v - s . u = delta * m + small noise, then divide by delta and round to get m

Unlike real Kyber, q is about 2^40 instead of 3329 (so the noise has room to grow),
each ciphertext holds one whole number, and nothing is compressed.
"""

import os

import numpy as np

from ad_targeting.settings import get_parameters

PARAMETERS = get_parameters("Kyber")
N = PARAMETERS["n"] # coefficients per polynomial
K = PARAMETERS["k"] # polynomials per vector
Q = PARAMETERS["q"] # ciphertext modulus
T = PARAMETERS["t"] # plaintext modulus: messages are whole numbers mod T
ETA = PARAMETERS["eta"] # small values are between -ETA and ETA
DELTA = Q // T # a message m is stored as DELTA * m


def multiply(a, b):
    """
    Multiply two polynomials mod X^N + 1 and mod Q.
    One of them must be small (secret, noise or a weight), so the int64 math can't overflow.
    """
    full = np.convolve(a, b)
    result = full[:N].copy()
    result[:N - 1] -= full[N:] # X^N = -1, so the high half wraps around negated
    return result % Q


def random_small(count):
    """`count` polynomials with coefficients from -ETA to ETA (Kyber's centered binomial noise)."""
    bits = np.unpackbits(np.frombuffer(os.urandom(count * N * 2 * ETA // 8), dtype=np.uint8))
    bits = bits.reshape(count, N, 2 * ETA).astype(np.int64)
    return bits[..., :ETA].sum(axis=-1) - bits[..., ETA:].sum(axis=-1)


def random_uniform(shape):
    """Polynomials with coefficients spread evenly over 0..Q-1."""
    count = int(np.prod(shape)) * N
    values = np.frombuffer(os.urandom(8 * count), dtype=np.uint64) & np.uint64(2**40 - 1)
    return (values % np.uint64(Q)).astype(np.int64).reshape(*shape, N)


def generate_keys():
    """Returns (public_key, secret_key). public_key = (A, t), secret_key = s."""
    A = random_uniform((K, K))
    s = random_small(K)
    e = random_small(K)
    t = np.array([sum(multiply(A[i, j], s[j]) for j in range(K)) for i in range(K)])
    t = (t + e) % Q
    return (A, t), s


def encrypt(public_key, message):
    """Encrypt one whole number (|message| < T / 2). Returns the ciphertext (u, v)."""
    A, t = public_key
    r = random_small(K)
    e1 = random_small(K)
    e2 = random_small(1)[0]
    u = np.array([sum(multiply(A[j, i], r[j]) for j in range(K)) for i in range(K)])  # A^T * r
    u = (u + e1) % Q
    v = (sum(multiply(t[i], r[i]) for i in range(K)) + e2) % Q
    v[0] = (v[0] + DELTA * int(message)) % Q
    return u, v


def decrypt(secret_key, ciphertext):
    """Recover the whole number hidden in the first coefficient, as a signed value."""
    u, v = ciphertext
    noisy = (v - sum(multiply(secret_key[i], u[i]) for i in range(K))) % Q  # DELTA*m + noise
    message = round(int(noisy[0]) * T / Q) % T
    return message - T if message >= T // 2 else message


def weighted_sum(ciphertexts, weights):
    """
    Server side: an encryption of sum(weight[i] * message[i]), using only ciphertexts
    and plain whole-number weights. No keys needed.
    """
    weights = np.asarray(weights, dtype=np.int64)
    u = np.tensordot(weights, np.array([c[0] for c in ciphertexts]), axes=1) % Q
    v = np.tensordot(weights, np.array([c[1] for c in ciphertexts]), axes=1) % Q
    return u, v


def add(a, b):
    """Encryption of the sum of two hidden numbers."""
    return (a[0] + b[0]) % Q, (a[1] + b[1]) % Q


# coefficient is stored as an 8 byte little endian integer.
CIPHERTEXT_SIZE = (K + 1) * N * 8


def public_key_to_bytes(public_key):
    A, t = public_key
    return np.concatenate([A.ravel(), t.ravel()]).astype("<i8").tobytes()


def public_key_from_bytes(data):
    values = np.frombuffer(data, dtype="<i8").astype(np.int64)
    if values.size != (K * K + K) * N or values.min() < 0 or values.max() >= Q:
        raise ValueError("Invalid Kyber public key")
    return values[:K * K * N].reshape(K, K, N), values[K * K * N:].reshape(K, N)


def ciphertexts_to_bytes(ciphertexts):
    return b"".join(
        np.concatenate([u.ravel(), v.ravel()]).astype("<i8").tobytes() for u, v in ciphertexts
    )


def ciphertexts_from_bytes(data, expected_count=None):
    if len(data) == 0 or len(data) % CIPHERTEXT_SIZE != 0:
        raise ValueError("Invalid Kyber ciphertext size")
    values = np.frombuffer(data, dtype="<i8").astype(np.int64).reshape(-1, K + 1, N)
    if values.min() < 0 or values.max() >= Q:
        raise ValueError("Invalid Kyber ciphertext values")
    if expected_count is not None and len(values) != expected_count:
        raise ValueError(f"Expected {expected_count} Kyber ciphertexts")
    return [(value[:K], value[K]) for value in values]
