from math import floor
from secrets import token_bytes

import numpy as np


def encrypt_scalar(params, public_key, value):
    """Encrypt a scalar with a fresh, uniformly random binary vector."""
    random_bytes = token_bytes((params.m + 7) // 8)
    packed_bits = np.frombuffer(random_bytes, dtype=np.uint8)
    random_vector = np.unpackbits(packed_bits, count=params.m).reshape(params.m, 1)

    ciphertext = public_key @ random_vector
    ciphertext[0, 0] += floor(params.q / params.t) * value
    return ciphertext % params.q
