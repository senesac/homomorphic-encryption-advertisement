"""
Server-side exponential elliptic-curve ElGamal, using HEU.

The server only ever receives the client's public key, so it can compute on encrypted
profiles but cannot decrypt them or the scores it produces. For each ad it computes
    Enc(score) = Enc(0) + sum over categories of weight[i] * Enc(profile[i])
using HEU's evaluator: mul(ciphertext, k) multiplies the hidden number by a plain whole
number k, and add_inplace adds two hidden numbers.
"""

import base64
import json

from ad_targeting.heu import dump_ciphertexts, encode_vector, get_heu, load_ciphertexts, load_public_context
from ad_targeting.settings import CATEGORIES
from server.encryption.ServerEncryption import ServerEncryption


class ElGamalServer(ServerEncryption):
    def __init__(self):
        super().__init__("ElGamal")

    @staticmethod
    def _load_public_context(context_bytes):
        return load_public_context(context_bytes, get_heu().SchemaType.ElGamal)

    def load_profile(self, context_bytes, ciphertext_bytes):
        """
        Load the public key and the 20 encrypted profile entries.
        Returns (context, ciphertexts), which the handler passes straight to score().
        Any bad input raises ValueError, which the handler turns into a 400 response.
        """
        # Public key only, can encrypt and evaluate, not decrypt
        context = self.get_context(context_bytes, self._load_public_context)

        ciphertexts = load_ciphertexts(ciphertext_bytes, len(CATEGORIES))
        evaluator = context.evaluator()
        try:
            for ciphertext in ciphertexts:
                evaluator.mul(ciphertext, 1)
        except (ValueError, TypeError, RuntimeError) as error:
            raise ValueError("Invalid HEU ElGamal profile") from error
        return context, ciphertexts

    def score(self, encrypted_profile, weights):
        """
        Encrypted dot product of the profile with each ad's weights.
        Returns the same JSON format as the other backends:
            [{"name": ad name, "score": Base64 of a one-item ciphertext list}, ...]
        """
        context, ciphertexts = encrypted_profile
        if len(ciphertexts) != len(CATEGORIES):
            raise ValueError("Expected one ciphertext per category")
        evaluator = context.evaluator()
        encryptor = context.encryptor()
        scores = []
        for ad in weights:
            # Same encoding as the client so result is scaled by FIXED_SCALE ** 2
            encoded_weights = encode_vector(ad["scores"])
            # Start from a fresh encryption of 0 so every result carries new randomness
            # Without it the first point of the result would be (sum of weight[i] * r[i]) * G
            # The client knows every r[i] it usedso it can compute that sum and subtract it off, leaving the plaintext score * G
            result = encryptor.encrypt_raw(0)
            for value, weight in zip(ciphertexts, encoded_weights):
                if weight:  # zero weights add nothing so skip work
                    evaluator.add_inplace(result, evaluator.mul(value, int(weight)))
            scores.append({
                "name": ad["name"],
                "score": base64.b64encode(dump_ciphertexts([result])).decode("ascii"),
            })
        return json.dumps(scores).encode("utf-8")