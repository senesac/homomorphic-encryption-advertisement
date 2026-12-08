"""
Server side of the simple Kyber-style scheme (see ad_targeting/kyber.py).

For each ad:  Enc(score) = Enc(0) + sum over categories of weight[i] * Enc(profile[i])
The server only has the public key, so it can compute this but cannot decrypt it.
Starting from a fresh Enc(0) gives every result new randomness, like the ElGamal backend.
"""

import base64
import json

import numpy as np

from ad_targeting import kyber
from ad_targeting.settings import CATEGORIES, FIXED_SCALE
from server.encryption.ServerEncryption import ServerEncryption


class KyberServer(ServerEncryption):
    def __init__(self):
        super().__init__("Kyber")

    def load_profile(self, context_bytes, ciphertext_bytes):
        public_key = self.get_context(context_bytes, kyber.public_key_from_bytes)
        ciphertexts = kyber.ciphertexts_from_bytes(ciphertext_bytes, expected_count=len(CATEGORIES))
        return public_key, ciphertexts

    def score(self, encrypted_profile, weights):
        public_key, ciphertexts = encrypted_profile
        scores = []
        for ad in weights:
            encoded_weights = np.rint(ad["scores"] * FIXED_SCALE).astype(np.int64)
            result = kyber.add(kyber.encrypt(public_key, 0), kyber.weighted_sum(ciphertexts, encoded_weights))
            scores.append({
                "name": ad["name"],
                "score": base64.b64encode(kyber.ciphertexts_to_bytes([result])).decode("ascii"),
            })
        return json.dumps(scores).encode("utf-8")
