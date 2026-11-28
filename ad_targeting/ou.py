"""HEU OU serialization and fixed-point encoding shared by both backends."""

import base64
from functools import lru_cache
import json
import os

import numpy as np

from ad_targeting.settings import CATEGORIES, FIXED_SCALE

MAX_ENCODED_SCORE = len(CATEGORIES) * FIXED_SCALE ** 2


@lru_cache(maxsize=1)
def get_heu():
    # HEU selects its process-wide arithmetic library on first initialization.
    os.environ.setdefault("BIGINT_LIB", "gmp")
    try:
        from heu import phe
    except ImportError as error:
        raise RuntimeError(
            "OU requires sf-heu in a compatible Python environment. "
            "Use .venv-heu/bin/python (Python 3.10), or install "
            "sf-heu==0.6.0b0 in a supported environment."
        ) from error
    return phe


def encode_vector(data):
    """Bound the magnitude of every encoded dot product by MAX_ENCODED_SCORE."""
    values = np.asarray(data, dtype=float)
    if values.shape != (len(CATEGORIES),):
        raise ValueError("Expected one value per category")
    if not np.all(np.isfinite(values)) or np.any(np.abs(values) > 1):
        raise ValueError("Profile and weight values must be finite and in [-1, 1]")
    return np.rint(values * FIXED_SCALE).astype(np.int64)


def load_public_context(data):
    phe = get_heu()
    try:
        context = phe.setup(phe.PublicKey.load_from(data))
        if context.get_schema() != phe.SchemaType.OU:
            raise ValueError("Expected an HEU OU public key")
        if int(context.public_key().plaintext_bound()) < MAX_ENCODED_SCORE:
            raise ValueError("OU plaintext range is too small")
        return context
    except (ValueError, TypeError, RuntimeError, IndexError, OverflowError) as error:
        raise ValueError("Invalid HEU OU public context") from error


def load_ciphertexts(data, expected_count=None):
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
    except (ValueError, TypeError, RuntimeError, IndexError, OverflowError) as error:
        raise ValueError("Invalid HEU OU ciphertexts") from error


def dump_ciphertexts(values):
    return json.dumps([
        base64.b64encode(value.serialize()).decode("ascii") for value in values
    ]).encode("utf-8")
