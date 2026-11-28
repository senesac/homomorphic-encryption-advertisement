"""Evaluate fixed-point OU dot products with HEU's public-only native kit."""

import base64
import json

from ad_targeting.ou import (
    dump_ciphertexts,
    encode_vector,
    load_ciphertexts,
    load_public_context,
)
from ad_targeting.settings import CATEGORIES
from server.ServerEncryptionBackend import ServerEncryptionBackend


class OUServerBackend(ServerEncryptionBackend):
    def __init__(self):
        super().__init__("OU")

    def load_profile(self, context_bytes, ciphertext_bytes):
        context = load_public_context(context_bytes)
        ciphertexts = load_ciphertexts(ciphertext_bytes, len(CATEGORIES))
        # Validate that each native ciphertext is compatible with the OU evaluator.
        evaluator = context.evaluator()
        try:
            for ciphertext in ciphertexts:
                evaluator.mul(ciphertext, 1)
        except (ValueError, TypeError, RuntimeError) as error:
            raise ValueError("Invalid HEU OU profile") from error
        return context, ciphertexts

    def score(self, encrypted_profile, weights):
        context, ciphertexts = encrypted_profile
        if len(ciphertexts) != len(CATEGORIES):
            raise ValueError("Expected one ciphertext per category")
        evaluator = context.evaluator()
        encryptor = context.encryptor()
        scores = []
        for ad in weights:
            encoded_weights = encode_vector(ad["scores"])
            # A fresh encrypted zero re-randomizes every result, including zero scores.
            result = encryptor.encrypt_raw(0)
            for value, weight in zip(ciphertexts, encoded_weights):
                if weight:
                    evaluator.add_inplace(result, evaluator.mul(value, int(weight)))
            scores.append({
                "name": ad["name"],
                "score": base64.b64encode(dump_ciphertexts([result])).decode("ascii"),
            })
        return json.dumps(scores).encode("utf-8")
