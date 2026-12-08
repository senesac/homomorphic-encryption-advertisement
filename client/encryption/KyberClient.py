"""
Client side of the simple Kyber-style scheme (see ad_targeting/kyber.py).
The secret key stays on this instance.

Like ElGamal, each profile entry is its own ciphertext (20 per profile), and values
use the same FIXED_SCALE=100 rounding, so scores come back scaled by FIXED_SCALE ** 2.
"""

import numpy as np

from ad_targeting import kyber
from ad_targeting.settings import FIXED_SCALE, get_parameters
from client.encryption.ClientEncryption import ClientEncryption


class KyberClient(ClientEncryption):
    def __init__(self):
        super().__init__("Kyber")
        self.parameters = get_parameters("Kyber")
        self.create_context()

    def create_context(self):
        self.public_key, self.secret_key = kyber.generate_keys()

    def public_context(self):
        """Public key (A, t) only. The server cannot decrypt with it."""
        return kyber.public_key_to_bytes(self.public_key)

    def encrypt_data(self, data):
        encoded = np.rint(np.asarray(data) * FIXED_SCALE).astype(np.int64)
        return kyber.ciphertexts_to_bytes(kyber.encrypt(self.public_key, value) for value in encoded)

    def decrypt_data(self, data):
        [ciphertext] = kyber.ciphertexts_from_bytes(data, expected_count=1)
        return np.array([kyber.decrypt(self.secret_key, ciphertext) / FIXED_SCALE ** 2])
