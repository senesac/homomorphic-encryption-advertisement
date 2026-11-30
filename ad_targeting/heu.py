"""
Helpers shared by every scheme that uses SecretFlow HEU (ElGamal now, OU later).

Both the client and the server backends use this module for:
  - loading HEU (lazily, so CKKS/BFV/Plaintext still work on Python 3.13 without HEU),
  - fixed-point encoding: HEU schemes only work on whole numbers, so values in [-1, 1]
    are multiplied by FIXED_SCALE and rounded, exactly like BFV,
  - turning public keys and ciphertexts into bytes and back (JSON + Base64, never pickle),
  - decrypting scores and checking they are in the range a real dot product can produce.
"""

import base64
from functools import lru_cache
import json
import os

import numpy as np

from ad_targeting.settings import CATEGORIES, FIXED_SCALE

# Profile and weights are each scaled to whole numbers in [-FIXED_SCALE, FIXED_SCALE],
# so a dot product over all categories is at most 20 * 100 * 100 = 200,000 in magnitude.
MAX_ENCODED_SCORE = len(CATEGORIES) * FIXED_SCALE ** 2

# Bits needed to hold MAX_ENCODED_SCORE (18 bits, i.e. |score| < 262,144).
RANGE_BITS = MAX_ENCODED_SCORE.bit_length()

@lru_cache(maxsize=1)
def get_heu():
    """
    Import HEU once and return its `phe` module.
    """
    os.environ.setdefault("BIGINT_LIB", "openssl")
    try:
        from heu import phe
    except ImportError as error:
        raise RuntimeError(
            "This scheme requires sf-heu, which only supports Python 3.10. "
            "Use .venv-heu/bin/python (see readme)."
        ) from error
    return phe


def encode_vector(data):
    """
    Fixed-point encode a profile or ad weight vector.

    Checks there is one finite value in [-1, 1] per category, then multiplies by
    FIXED_SCALE and rounds: 0.577 -> 58. The client encodes the profile and the server
    encodes the weights, so a decrypted dot product is scaled by FIXED_SCALE ** 2.
    """
    values = np.asarray(data, dtype=float)
    if values.shape != (len(CATEGORIES),):
        raise ValueError("Expected one value per category")
    if not np.all(np.isfinite(values)) or np.any(np.abs(values) > 1):
        raise ValueError("Profile and weight values must be finite and in [-1, 1]")
    return np.rint(values * FIXED_SCALE).astype(np.int64)


def load_public_context(data, schema):
    """
    Server side: turn the client's public key bytes into an HEU kit.

    phe.setup(public_key) returns a DestinationHeKit, which can encrypt and do
    homomorphic math but has no secret key or decryptor, so the server cannot
    decrypt anything. Rejects keys for a different scheme and keys whose plaintext range is too small for our scores.
    """
    phe = get_heu()
    try:
        context = phe.setup(phe.PublicKey.load_from(data))
        if context.get_schema() != schema:
            raise ValueError(f"Expected an HEU {schema} public key")
        if int(context.public_key().plaintext_bound()) < MAX_ENCODED_SCORE:
            raise ValueError("HEU plaintext range is too small for the dot product")
        return context
    except (ValueError, TypeError, RuntimeError, IndexError, OverflowError) as error:
        raise ValueError("Invalid HEU public context") from error


def load_ciphertexts(data, expected_count=None):
    """
    Bytes -> list of HEU ciphertexts. The format is a JSON list of Base64 strings,
    one per ciphertext, as written by dump_ciphertexts.

    This only parses bytes. It does not prove a ciphertext belongs to a given scheme;
    the server checks that separately (see ElGamalServerBackend.load_profile).
    """
    phe = get_heu()
    try:
        items = json.loads(data)
        if not isinstance(items, list) or not items:
            raise ValueError("Expected a nonempty ciphertext list")
        if expected_count is not None and len(items) != expected_count:
            raise ValueError("Unexpected ciphertext count")
        result = []
        for item in items:
            if not isinstance(item, str):
                raise ValueError("Expected Base64 ciphertext strings")
            raw = base64.b64decode(item, validate=True)
            if not raw:
                raise ValueError("Empty ciphertext")
            result.append(phe.Ciphertext.load_from(raw))
        return result
    except (ValueError, TypeError, RuntimeError, IndexError, OverflowError, UnicodeDecodeError) as error:
        raise ValueError("Invalid HEU ciphertexts") from error


def dump_ciphertexts(values):
    """List of HEU ciphertexts -> JSON list of Base64 strings, using HEU's own serialization."""
    return json.dumps([
        base64.b64encode(value.serialize()).decode("ascii") for value in values
    ]).encode("utf-8")


def decrypt_scores(decryptor, ciphertexts):
    """
    Client side: decrypt fixed-point dot products and return them as real numbers.

    decrypt_in_range raises if the plaintext needs more than RANGE_BITS bits. That blocks
    malformed or malicious results, and also ciphertexts made with a different key
    (they decrypt to a huge random number). RANGE_BITS allows up to 262,143, so we
    then tighten the limit to MAX_ENCODED_SCORE. Finally, dividing by FIXED_SCALE ** 2
    undoes the scaling of both the profile and the weights.
    """
    values = []
    for ciphertext in ciphertexts:
        try:
            value = int(decryptor.decrypt_in_range(ciphertext, RANGE_BITS))
        except RuntimeError as error:
            raise ValueError("Score is outside the supported dot-product range") from error
        if abs(value) > MAX_ENCODED_SCORE:
            raise ValueError("Score is outside the supported dot-product range")
        values.append(value)
    return np.array(values, dtype=float) / (FIXED_SCALE ** 2)